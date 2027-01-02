/*
 * Copyright (c) 2026 Bram Ton
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */


#include <sys/param.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <assert.h>
#define L2CAP_SOCKET_CHECKED
#include <bluetooth.h>
#include <endian.h>
#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <uuid.h>

#include "att.h"

#define NG_L2CAP_PSM_ATT 0x001F /* Should add to ng_l2cap.h */

struct att_session {
	int so; /* Socket L2CAP */
	int fatal; /* errno that killed the session */
	uint8_t errcode;
	uint16_t errhandle;
	uint16_t mtu;
	bool mtu_done; /* mtu exchange already done */
	uint8_t *rsp;
	bool busy;
	att_notify_cb_t *notify_cb;
	void *notify_ctx;
};

static ssize_t att_transaction(struct att_session *ss,
		const uint8_t *pdu, size_t pdulen, void *buf, size_t len);
static ssize_t att_read_attr_list(struct att_session *ss, uint8_t opc,
		uint16_t hstart, uint16_t hend, const uuid_t *type,
		uint8_t *buf, size_t len);
static int att_send(struct att_session *ss, const uint8_t *pdu, size_t len);
static ssize_t att_recv(struct att_session *ss, const struct timespec *tend);
static void att_uuid_to_wire(uint8_t *buf, const uuid_t *uuid, size_t size);
static void att_uuid_from_wire(uuid_t *uuid, const uint8_t *buf, size_t size);
static void att_dispatch(struct att_session *ss, size_t len);

/* Bluetooth Base UUID 00000000-0000-1000-8000-00805F9B34FB */
/* Should add to libbluetooth somewhere (see also sdp.c) */
static const uuid_t BT_BASE_UUID = {
	.time_low = 0x00000000,
	.time_mid = 0x0000,
	.time_hi_and_version = 0x1000,
	.clock_seq_hi_and_reserved = 0x80,
	.clock_seq_low = 0x00,
	.node = { 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb }
};

/* Returns true if uuid is 2 octet version */
static bool
att_uuid_is16(const uuid_t *u)
{
	if (u->time_low > 0xffff || u->time_mid != 0 ||
			u->time_hi_and_version != 0x1000 ||
			memcmp(&u->clock_seq_hi_and_reserved,
				&BT_BASE_UUID.clock_seq_hi_and_reserved, 8)) {
		return (false);
	} else {
		return (true);
	}
}

static void
att_dispatch(struct att_session *ss, size_t len)
{
	if (len < 3)
		return;

	const uint8_t opc = ss->rsp[0];
	if (opc == ATT_OP_HANDLE_NTF || opc == ATT_OP_HANDLE_IND) {
		if (ss->notify_cb != NULL) {
			ss->notify_cb(ss->notify_ctx, le16dec(ss->rsp + 1),
					ss->rsp + 3, len - 3, false);
		}
		if (opc == ATT_OP_HANDLE_IND) {
			const uint8_t pdu = ATT_OP_HANDLE_CFM;
			att_send(ss, &pdu, 1);
		}
	}

	if (opc == ATT_OP_MULTI_HANDLE_NTF && ss->notify_cb != NULL) {
		size_t off = 1; /* skip the opcode */
		/* each tuple: handle(2), length(2), value(length) */
		while (len - off >= 4) {
			const uint16_t handle = le16dec(ss->rsp + off);
			off += 2;
			const uint16_t vlen = le16dec(ss->rsp + off);
			off += 2;
			const size_t n = MIN(vlen, len - off);
			ss->notify_cb(ss->notify_ctx, handle, ss->rsp + off,
					n, n < vlen);
			off += n;
		}
	}
}

struct att_session *
att_open(bdaddr_t const *l, bdaddr_t const *r, uint8_t const bdaddr_type)
{
	struct sockaddr_l2cap sa;
	struct att_session *ss = NULL;
	int error = 0;

	if (l == NULL || r == NULL) {
		errno = EINVAL;
		return (NULL);
	}

	if (bdaddr_type != BDADDR_BREDR && bdaddr_type != BDADDR_LE_PUBLIC &&
			bdaddr_type != BDADDR_LE_RANDOM) {
		errno = EINVAL;
		return (NULL);
	}

	if ((ss = calloc(1, sizeof(*ss))) == NULL)
		return (NULL);
	/* at this stage, ss->fatal == 0 and ss->busy == false; */
	ss->so = -1; /* prevent closing descriptor 0 if socket() fails */

	ss->so = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BLUETOOTH_PROTO_L2CAP);
	if (ss->so < 0) {
		error = errno;
		goto fail;
	}

	memset(&sa, 0, sizeof(sa));
	/* Bind to local address */
	sa.l2cap_len = sizeof(sa);
	sa.l2cap_family = AF_BLUETOOTH;
	sa.l2cap_bdaddr_type = bdaddr_type;
	bdaddr_copy(&sa.l2cap_bdaddr, l);

	if (bind(ss->so, (struct sockaddr *) &sa, sizeof(sa)) < 0) {
		error = errno;
		goto fail;
	}

	/* Connect to remote address */
	if (bdaddr_type != BDADDR_BREDR) {
		sa.l2cap_cid = NG_L2CAP_ATT_CID;
	} else {
		sa.l2cap_psm = htole16(NG_L2CAP_PSM_ATT);
	}
	bdaddr_copy(&sa.l2cap_bdaddr, r);
	if (connect(ss->so, (struct sockaddr *) &sa, sizeof(sa)) < 0) {
		error = errno;
	    	goto fail;
	}

	/* Determine current MTU */
	if (bdaddr_type != BDADDR_BREDR) {
		ss->mtu = ATT_MTU_MIN_LE;
	} else {
		socklen_t len = sizeof(ss->mtu);
		if (getsockopt(ss->so, SOL_L2CAP, SO_L2CAP_IMTU,
					&ss->mtu, &len) == -1) {
			error = errno;
			goto fail;
		}
		if (ss->mtu < ATT_MTU_MIN_LE) {
			error = EINVAL;
			goto fail;
		}
		ss->mtu = MIN(ss->mtu, ATT_PDU_MAX);
		ss->mtu_done = true;
	}

	/* Allocate 1 extra, to detect oversized messages */
	if ((ss->rsp = malloc(ATT_PDU_MAX + 1)) == NULL) {
		error = ENOMEM;
		goto fail;
	}

	return (ss);

fail:
	att_close(ss);
	errno = error;
	return (NULL);
}

void
att_close(struct att_session *ss)
{
	if (ss != NULL) {
		if (ss->so >= 0)
			close(ss->so);
		if (ss->rsp != NULL)
			free(ss->rsp);
		memset(ss, 0, sizeof(*ss));
		free(ss);
	}

}

int
att_set_notify_cb(struct att_session *ss, att_notify_cb_t *cb, void *ctx)
{
	if (ss == NULL) {
		errno = EINVAL;
		return (-1);
	}

	ss->notify_cb = cb;
	ss->notify_ctx = ctx;
	return (0);
}

int
att_process(struct att_session *ss)
{
	ssize_t n;
	if (ss == NULL) {
		errno = EINVAL;
		return (-1);
	}

	if (ss->busy) {
		errno = EBUSY;
		return (-1);
	}

	if (ss->fatal != 0) {
		errno = ss->fatal;
		return (-1);
	}

	n = att_recv(ss, NULL); /* NULL: don't wait */
	if (n < 0)
		return (-1);

	/* value points into ss->rsp: block requests from the callback */
	ss->busy = true;
	att_dispatch(ss, n);
	ss->busy = false;
	return (0);
}

int
att_exchange_mtu(struct att_session *ss, uint16_t mtu)
{
	uint8_t pdu[3], rsp[2];
	uint16_t rmtu;
	ssize_t r;

	if (ss == NULL || mtu < ATT_MTU_MIN_LE || mtu > ATT_PDU_MAX) {
		errno = EINVAL;
		return (-1);
	}

	if (ss->mtu_done) {
		errno = EALREADY;
		return (-1);
	}

	pdu[0] = ATT_OP_EXCHANGE_MTU_REQ;
	le16enc(pdu + 1, mtu);

	r = att_transaction(ss, pdu, 3, rsp, 2);
	if (r < 0)
		return (-1);

	rmtu = le16dec(rsp);
	if (r != 2 || rmtu < ATT_MTU_MIN_LE) {
		errno = EBADMSG;
		return (-1);
	}

	ss->mtu = MIN(mtu, rmtu);
	ss->mtu_done = true;

	return (ss->mtu);
}

ssize_t
att_find_info(struct att_session *ss, uint16_t hstart, uint16_t hend,
		struct att_info *info, size_t ninfo)
{
	uint8_t pdu[5], rsp[ATT_PDU_MAX];
	ssize_t r;
	size_t esize, ne;

	if (ss == NULL || hstart == 0x0000 || (hstart > hend)
		|| info == NULL || ninfo == 0) {
		errno = EINVAL;
		return (-1);
	}

	pdu[0] = ATT_OP_FIND_INFO_REQ;
	le16enc(pdu + 1, hstart);
	le16enc(pdu + 3, hend);
	r = att_transaction(ss, pdu, sizeof(pdu), rsp, ATT_PDU_MAX);
	if (r < 0)
		return (-1);

	/* minimal response msg is format(1) + handle(2) + uuid_16bit(2)  = 5 octets */
	if (r < 5 || (rsp[0] != 0x01 && rsp[0] != 0x02)) {
		errno = EBADMSG;
		return (-1);
	}

	/* size of an entry <handle, uuid> */
	esize = 2 + (rsp[0] == 1 ? 2 : 16);
	if ((size_t)(r - 1) % esize != 0) {
		errno = EBADMSG;
		return (-1);
	}

	ne = (size_t)(r - 1) / esize; /* number of entries */
	if (ne > ninfo)
		ne = ninfo;
	for (size_t i = 0; i < ne; i++) {
		const uint8_t *p = &rsp[1 + i * esize];
		info[i].handle = le16dec(p);
		att_uuid_from_wire(&info[i].uuid, p + 2, esize - 2);
	}

	return (ssize_t)ne;
}



ssize_t
att_find_by_type_value(struct att_session *ss, uint16_t hstart, uint16_t hend,
		const uuid_t *type, const void *val, size_t nval,
		struct att_range *hinfo, size_t nhinfo)
{
	uint8_t pdu[ATT_PDU_MAX], rsp[ATT_PDU_MAX];
	uint16_t pdu_len;
	ssize_t r;
	size_t ne;

	if (ss == NULL || hstart == 0x0000 || (hstart > hend) || type == NULL ||
			(val == NULL && nval != 0) ||
			hinfo == NULL || nhinfo == 0) {
		errno = EINVAL;
		return (-1);
	}

	if (nval > (ss->mtu - 7)) {
		errno = EMSGSIZE;
		return (-1);
	}

	if (!att_uuid_is16(type)) {
		errno = EINVAL;
		return (-1);
	}

	pdu[0] = ATT_OP_FIND_BY_TYPE_VALUE_REQ;
	le16enc(pdu + 1, hstart);
	le16enc(pdu + 3, hend);
	le16enc(pdu + 5, (uint16_t)type->time_low);
	if (nval > 0)
		memcpy(pdu + 7, val, nval);

	pdu_len = 7 + nval;
	r = att_transaction(ss, pdu, pdu_len, rsp, ATT_PDU_MAX);
	if (r < 0)
		return (-1);

	if (r < 4 || (r % 4) != 0) {
		errno = EBADMSG;
		return (-1);
	}

	ne = (size_t)(r / 4); /* number of Handle Informations */
	if (ne > nhinfo)
		ne = nhinfo;
	for (size_t i = 0; i < ne; i++) {
		hinfo[i].start = le16dec(rsp + 4 * i);
		hinfo[i].end = le16dec(rsp + 4 * i + 2);
	}

	return (ne);
}

ssize_t
att_read_by_type(struct att_session *ss, uint16_t hstart, uint16_t hend,
		const uuid_t *type, uint8_t *buf, size_t nbuf)
{
	ssize_t r;
	r = att_read_attr_list(ss, ATT_OP_READ_BY_TYPE_REQ, hstart, hend, type,
			buf, nbuf);
	return (r);
}

ssize_t
att_read(struct att_session *ss, uint16_t handle, void *buf, size_t nbuf)
{
	uint8_t pdu[3];

	if (ss == NULL || handle == 0x0000 || buf == NULL || nbuf == 0) {
		errno = EINVAL;
		return (-1);
	}

        pdu[0] = ATT_OP_READ_REQ;
	le16enc(pdu + 1, handle);

	return (att_transaction(ss, pdu, sizeof(pdu), buf, nbuf));
}

ssize_t
att_read_blob(struct att_session *ss, uint16_t handle, uint16_t offset,
		void *buf, size_t nbuf)
{
	uint8_t pdu[5];

	if (ss == NULL || handle == 0x0000 || offset > ATT_VAL_LEN_MAX ||
			buf == NULL || nbuf == 0) {
		errno = EINVAL;
		return (-1);
	}

        pdu[0] = ATT_OP_READ_BLOB_REQ;
	le16enc(pdu + 1, handle);
	le16enc(pdu + 3, offset);

	return (att_transaction(ss, pdu, sizeof(pdu), buf, nbuf));
}

ssize_t
att_read_multi(struct att_session *ss, const uint16_t *handle, size_t nhandle,
		void *buf, size_t nbuf)
{
	uint8_t pdu[ATT_PDU_MAX];
	uint16_t max_handles;

	if (ss == NULL || handle == NULL || buf == NULL || nbuf == 0 ||
			nhandle < 2) {
		errno = EINVAL;
		return (-1);
	}

	max_handles = (ss->mtu - 1) / 2;
	if (nhandle > max_handles) {
		errno = EMSGSIZE;
		return (-1);
	}

	for (size_t i = 0; i < nhandle; i++) {
		if (handle[i] == 0x0000)  {
			errno = EINVAL;
			return (-1);
		}
	}

	pdu[0] = ATT_OP_READ_MULTI_REQ;
	for (size_t i = 0; i < nhandle; i++) {
		le16enc(pdu + 1 + i * 2, handle[i]);
	}

	return (att_transaction(ss, pdu, 1 + 2 * nhandle, buf, nbuf));
}

ssize_t
att_read_by_group_type(struct att_session *ss, uint16_t hstart, uint16_t hend,
		const uuid_t *type, uint8_t *buf, size_t nbuf)
{
	ssize_t r;
	r = att_read_attr_list(ss, ATT_OP_READ_BY_GROUP_TYPE_REQ, hstart, hend,
			type, buf, nbuf);
	return (r);
}

ssize_t
att_read_multi_var(struct att_session *ss, const uint16_t *handles,
		size_t nhandles, void *buf, size_t nbuf)
{
	uint8_t pdu[ATT_PDU_MAX];
	ssize_t r;

	if (ss == NULL || handles == NULL || nhandles < 2 ||
			buf == NULL || nbuf == 0) {
		errno = EINVAL;
		return (-1);
	}

	if (nhandles > (size_t)(ss->mtu - 1) / 2) {
		errno = EMSGSIZE;
		return (-1);
	}

	for (size_t i = 0; i < nhandles; i++) {
		if (handles[i] == 0x0000) {
			errno = EINVAL;
			return (-1);
		}
	}

	pdu[0] = ATT_OP_READ_MULTI_VAR_REQ;
	for (size_t i = 0; i < nhandles; i++)
		 le16enc(pdu + 1 + i * 2, handles[i]);

	r = att_transaction(ss, pdu, 1 + nhandles * 2, buf, nbuf);
	if (r < 0)
		return (-1);

	/* response should have at least one value length field */
	if (r < 2) {
		errno = EBADMSG;
		return (-1);
	}



	return (r);
}

/* Write functions */
int
att_write(struct att_session *ss, uint16_t handle, const void *val, size_t nval)
{
	uint8_t pdu[ATT_PDU_MAX];
	ssize_t r;

	if (ss == NULL || handle == 0x0000 || (val == NULL && nval != 0) ||
			nval > ATT_VAL_LEN_MAX) {
		errno = EINVAL;
		return (-1);
	}

	if (nval > (size_t)ss->mtu - 3) {
		errno = EMSGSIZE;
		return (-1);
	}

	pdu[0] = ATT_OP_WRITE_REQ;
	le16enc(pdu + 1, handle);
	if (nval > 0)
		memcpy(pdu + 3, val, nval);

	r = att_transaction(ss, pdu, 3 + nval, NULL, 0);
	return (r < 0 ? -1 : 0);
}

int
att_write_cmd(struct att_session *ss, uint16_t handle,
		const void *val, size_t nval)
{
	uint8_t pdu[ATT_PDU_MAX];

	if (ss == NULL || handle == 0x0000 || (val == NULL && nval != 0) ||
			nval > ATT_VAL_LEN_MAX) {
		errno = EINVAL;
		return (-1);
	}

	if (nval > (size_t)ss->mtu - 3) {
		errno = EMSGSIZE;
		return (-1);
	}

	pdu[0] = ATT_OP_WRITE_CMD;
	le16enc(pdu + 1, handle);
	if (nval > 0)
		memcpy(pdu + 3, val, nval);

	return (att_send(ss, pdu, 3 + nval));
}

int
att_prepare_write(struct att_session *ss, uint16_t handle, uint16_t offset,
		const void *val, size_t nval)
{
	uint8_t pdu[ATT_PDU_MAX], rsp[ATT_PDU_MAX - 1];
	ssize_t r;

	if (ss == NULL || handle == 0x0000 || (val == NULL && nval != 0)) {
		errno = EINVAL;
		return (-1);
	}
	if (offset > ATT_VAL_LEN_MAX || nval > ATT_VAL_LEN_MAX - offset) {
		errno = EINVAL;
		return (-1);
	}

	if (nval > (size_t)ss->mtu - 5) {
		errno = EMSGSIZE;
		return (-1);
	}

	pdu[0] = ATT_OP_PREPARE_WRITE_REQ;
	le16enc(pdu + 1, handle);
	le16enc(pdu + 3, offset);
	if (nval > 0)
		memcpy(pdu + 5, val, nval);

	r = att_transaction(ss, pdu, 5 + nval, rsp, ATT_PDU_MAX - 1);
	if (r < 0)
		return (-1);
	if ((size_t)r != 4 + nval || memcmp(pdu + 1, rsp, 4 + nval) != 0) {
		errno = EBADMSG;
		return (-1);
	}
	return (0);
}

int
att_execute_write(struct att_session *ss, bool commit)
{
	uint8_t pdu[2];
	ssize_t r;

	if (ss == NULL) {
		errno = EINVAL;
		return (-1);
	}

	pdu[0] = ATT_OP_EXECUTE_WRITE_REQ;
	pdu[1] = commit ? 0x01 : 0x00;

	r = att_transaction(ss, pdu, 2, NULL, 0);
	if (r < 0)
		return (-1);
	return (0);
}

static ssize_t
att_transaction(struct att_session *ss, const uint8_t *pdu, size_t pdulen,
		void *buf, size_t nbuf)
{
	struct timespec tend;
	ssize_t n;
	uint8_t opc;

	assert(ss != NULL);

	if (ss->busy) {
		errno = EBUSY;
		return (-1);
	}
	ss->busy = true;

	if (pdulen == 0 || pdulen > ss->mtu) {
		errno = EINVAL;
		goto fail;
	}

	opc = pdu[0];
	/* Only plain requests: even opcode, no command/signature flags */
	if (((opc & 1) != 0) || ((opc & ~ATT_OPC_METHOD_MSK) != 0) ||
			(opc == ATT_OP_HANDLE_CFM)) {
		errno = EINVAL;
		goto fail;
	}

	if (clock_gettime(CLOCK_MONOTONIC, &tend) == -1)
		goto fail;
	tend.tv_sec += ATT_TIMO;

	if (att_send(ss, pdu, pdulen) < 0)
		goto fail;

	for (;;) {
		n = att_recv(ss, &tend);
		if (n == -1) {
			if (errno == ETIMEDOUT)
				ss->fatal = errno;
			goto fail;
		}

		/* Response has opcode of request + 1 */
		if ((ss->rsp[0]) == opc + 1) {
			size_t plen = (size_t)n - 1;

			if (plen > nbuf) {
				errno = EMSGSIZE;
				goto fail;
			}
			if (plen > 0)
				memcpy(buf, ss->rsp + 1, plen);
			ss->busy = false;
			return ((ssize_t)plen);
		}

		/* Error response*/
		if (ss->rsp[0] == ATT_OP_ERROR_RSP && n == 5 &&
				ss->rsp[1] == pdu[0]) {
			errno = EPROTO;
			ss->errcode = ss->rsp[4];
			ss->errhandle = le16dec(ss->rsp + 2);
			goto fail;
		}

		/* Notification/Indication */
		if (ss->rsp[0] == ATT_OP_HANDLE_NTF ||
				ss->rsp[0] == ATT_OP_HANDLE_IND ||
				ss->rsp[0] == ATT_OP_MULTI_HANDLE_NTF) 
		       att_dispatch(ss, n);
	}
fail:
	ss->busy = false;
	return (-1);
}

/* Helper used by att_read_by_type() and att_read_by_group_type(). It returns the raw pdu with opcode, which makes it easy to use the iterator  */
ssize_t
att_read_attr_list(struct att_session *ss, uint8_t opc,
		uint16_t hstart, uint16_t hend, const uuid_t *type,
		uint8_t *buf, size_t nbuf)
{
	assert(opc == ATT_OP_READ_BY_TYPE_REQ ||
			opc == ATT_OP_READ_BY_GROUP_TYPE_REQ);

	uint8_t pdu[ATT_READ_TYPE_REQ_MAX];
       	size_t pdu_len, hsize;
       	ssize_t r;

	hsize = (opc == ATT_OP_READ_BY_GROUP_TYPE_REQ) ? 4 : 2;
	if (ss == NULL || hstart == 0x0000 || hstart > hend || type == NULL ||
			buf == NULL || nbuf < 2 + hsize) {
		errno = EINVAL;
		return (-1);
	}

	pdu[0] = opc;
	le16enc(pdu + 1, hstart);
	le16enc(pdu + 3, hend);

	if (att_uuid_is16(type)) {
		le16enc(pdu + 5, type->time_low);
		pdu_len = 1 + 2 + 2 + 2;
	} else {
		att_uuid_to_wire(pdu + 5, type, 16);
		pdu_len = ATT_READ_TYPE_REQ_MAX;
	}

	r = att_transaction(ss, pdu, pdu_len, buf + 1, nbuf - 1);
       	if (r < 0)
		return (-1);

	buf[0] = opc + 1; /* the response opcode */
	if ((size_t)r < 1 + hsize || buf[1] < hsize || (r - 1) % buf[1] != 0) {
	       	errno = EBADMSG;
	       	return (-1);
       	}

	return (r + 1); /* return full pdu with response opcode */
}

/*
 * Receive one PDU. Pass tend NULL to poll once
 */
static ssize_t
att_recv(struct att_session *ss, const struct timespec *tend)
{
	struct pollfd pfd;
	struct timespec tnow, tleft;
	int r;
	ssize_t n;

	pfd.fd = ss->so;
	pfd.events = POLLIN;

	for (;;) {
		if (clock_gettime(CLOCK_MONOTONIC, &tnow) == -1)
			return (-1);

		if (tend == NULL) {
			timespecclear(&tleft); /* still poll once, zero wait */
		} else if (timespeccmp(&tnow, tend, <)) {
			timespecsub(tend, &tnow, &tleft); /* tleft = tend - tnow */
		} else {
			timespecclear(&tleft); /* still poll once, zero wait */
		}

		r = ppoll(&pfd, 1, &tleft, NULL);
		if (r < 0) {
		       	if (errno == EINTR)
				continue; /* Recompute remaining time */
			return (-1);
		}
		if (r == 0) {
			/* no deadline: nothing pending; otherwise: expired */
			errno = (tend == NULL) ? EAGAIN : ETIMEDOUT;
			return (-1);
		}

		n = recv(ss->so, ss->rsp, ATT_PDU_MAX + 1, MSG_DONTWAIT);
		if (n < 0) {
		       	if (errno == EINTR || errno == EAGAIN)
				continue; /* Recompute remaining time */
			ss->fatal = errno;
			return (-1);
		}
		if (n == 0) {
			errno = ECONNRESET;
			ss->fatal = errno;
			return (-1);
		}
		if (n > ss->mtu) {
			errno = EBADMSG; /* Peer exceeded the negatiated MTU */
			return (-1);
		}

		return (n);
	}
}

static int
att_send(struct att_session *ss, const uint8_t *pdu, const size_t len)
{
	ssize_t n;

	assert(ss != NULL && pdu != NULL);

	if (ss->fatal != 0) {
		errno = ss->fatal;
		return (-1);
	}

	if (len == 0 || len > ss->mtu) {
		errno = EINVAL;
		return (-1);
	}

	while ((n = write(ss->so, pdu, len)) < 0) {
		if (errno != EINTR) {
			ss->fatal = errno;
			return (-1);
		}
	}

	if ((size_t)n != len) {
		errno = EIO;
		ss->fatal = errno;
		return (-1);
	}

	return (0);
}

static void
att_uuid_to_wire(uint8_t *buf, const uuid_t *uuid, size_t size)
{
	uint8_t be[16];

	assert(size == 2 || size == 16);
	if (size == 2) {
		le16enc(buf, uuid->time_low);
		return;
	}

	uuid_enc_be(be, uuid);
	for (int i = 0; i < 16; i++)
		buf[i] = be[15 - i];
}

static void
att_uuid_from_wire(uuid_t *uuid, const uint8_t *buf, size_t size)
{
	uint8_t be[16];

	assert(size == 2 || size == 16);
	if (size == 2) {
		*uuid = BT_BASE_UUID;
		uuid->time_low = le16dec(buf);
		return;
	}

	for (int i = 0; i < 16; i++)
		be[i] = buf[15 - i];
	uuid_dec_be(be, uuid);
}

int
att_getmtu(struct att_session *ss)
{
	if (ss == NULL) {
		errno = EINVAL;
		return (-1);
	}

	return (ss->mtu);
}

int
att_dlist_iter_init(struct att_dlist_iter *it, const uint8_t *pdu, size_t npdu)
{
	size_t hsize, esize;
	const uint8_t *b = pdu;

	if (it == NULL || pdu == NULL || npdu < 4) {
		errno = EINVAL;
		return (-1);
	}

	if (pdu[0] != ATT_OP_READ_BY_TYPE_RSP &&
			pdu[0] != ATT_OP_READ_BY_GROUP_TYPE_RSP) {
		errno = EINVAL;
		return (-1);
	}

	hsize = (pdu[0] == ATT_OP_READ_BY_TYPE_RSP) ? 2 : 4;
	esize = pdu[1];

	if (esize < hsize || npdu < (2 + hsize) || (npdu - 2) % esize != 0) {
		errno = EBADMSG;
		return (-1);
	}

	it->p = b + 2;
	it->left = npdu - 2;
	it->hsize = hsize;
	it->esize = esize;
	return (0);
}

int
att_dlist_iter_next(struct att_dlist_iter *it, struct att_dlist_entry *e)
{
	if (it == NULL || e == NULL) {
		errno = EINVAL;
		return (-1);
	}

	if (it->left == 0)
		return (1);

	e->start = le16dec(it->p);
	e->end = (it->hsize == 4) ? le16dec(it->p + 2) : e->start;
	e->value = it->p + it->hsize;
	e->len = it->esize - it->hsize;

	it->p += it->esize;
	it->left -= it->esize;
	return (0);
}

int
att_multiv_iter_init(struct att_multiv_iter *it, const uint8_t *pdu, size_t npdu)
{
	if (it == NULL || pdu == NULL || npdu < 4) {
		errno = EINVAL;
		return (-1);
	}

	it->p = pdu;
	it->left = npdu;
	return (0);
}

int
att_multiv_iter_next(struct att_multiv_iter *it, struct att_multiv_entry *e)
{
	uint16_t vlen;

	if (it == NULL || e == NULL) {
		errno = EINVAL;
		return (-1);
	}

	if (it->left == 0)
		return (1);

	/* length field should never be split */
	if (it->left < 2) {
		errno = EBADMSG;
		return (-1);
	}

	vlen = le16dec(it->p);
	if (vlen > ATT_VAL_LEN_MAX) {
		it->left = 0;
		errno = EBADMSG;
		return (-1);
	}
	it->p += 2;
	it->left -= 2;

	e->value = it->p;
	e->len = MIN(vlen, it->left);
	e->truncated = (e->len < vlen);

	it->p += e->len;
	it->left -= e->len;

	return (0);
}

int
att_geterror(struct att_session *ss, uint8_t *err, uint16_t *handle)
{
	if (ss == NULL || err == NULL || handle == NULL) {
		errno = EINVAL;
		return (-1);
	}

	*err = ss->errcode;
	*handle = ss->errhandle;
	return (0);
}

const char *
att_strerror(uint8_t code)
{
	switch (code) {
	case ATT_ERR_INVALID_HANDLE:
		return ("Invalid handle");
	case ATT_ERR_READ_NOT_PERMITTED:
		return ("Read not permitted");
	case ATT_ERR_WRITE_NOT_PERMITTED:
		return ("Write not permitted");
	case ATT_ERR_INVALID_PDU:
		return ("Invalid PDU");
	case ATT_ERR_INSUFFICIENT_AUTHENTICATION:
		return ("Insufficient authentication");
	case ATT_ERR_REQUEST_NOT_SUPPORTED:
		return ("Request not supported");
	case ATT_ERR_INVALID_OFFSET:
		return ("Invalid offset");
	case ATT_ERR_INSUFFICIENT_AUTHORIZATION:
		return ("Insufficient authorization");
	case ATT_ERR_PREPARE_QUEUE_FULL:
		return ("Prepare queue full");
	case ATT_ERR_ATTRIBUTE_NOT_FOUND:
		return ("Attribute not found");
	case ATT_ERR_ATTRIBUTE_NOT_LONG:
		return ("Attribute not long");
	case ATT_ERR_ENC_KEY_SIZE_TOO_SHORT:
		return ("Encryption key size too short");
	case ATT_ERR_INVALID_ATTRIBUTE_VALUE_LENGTH:
		return ("Invalid attribute value length");
	case ATT_ERR_UNLIKELY_ERROR:
		return ("Unlikely error");
	case ATT_ERR_INSUFFICIENT_ENCRYPTION:
		return ("Insufficient encryption");
	case ATT_ERR_UNSUPPORTED_GROUP_TYPE:
		return ("Unsupported group type");
	case ATT_ERR_INSUFFICIENT_RESOURCES:
		return ("Insufficient resources");
	case ATT_ERR_DATABASE_OUT_OF_SYNC:
		return ("Database out of sync");
	case ATT_ERR_VALUE_NOT_ALLOWED:
		return ("Value not allowed");
	}

	if (code >= 0x80 && code <= 0x9f)
		return ("Application error");
	if (code >= 0xE0 && code <= 0xff)
		return ("Profile/service error");
	return ("Unknown ATT error");
}

