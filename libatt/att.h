/*
 * Copyright (c) 2026 Bram Ton
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef _ATT_H_
#define _ATT_H_

#include <sys/types.h>

#include <bluetooth.h>
#include <time.h>
#include <stdbool.h>
#include <uuid.h>

#define ATT_OP_ERROR_RSP 1
#define ATT_OP_EXCHANGE_MTU_REQ 2
#define ATT_OP_EXCHANGE_MTU_RSP 3
#define ATT_OP_FIND_INFO_REQ 4
#define ATT_OP_FIND_INFO_RSP 5
#define ATT_OP_FIND_BY_TYPE_VALUE_REQ 6
#define ATT_OP_FIND_BY_TYPE_VALUE_RSP 7
#define ATT_OP_READ_BY_TYPE_REQ 8
#define ATT_OP_READ_BY_TYPE_RSP 9
#define ATT_OP_READ_REQ 0xa
#define ATT_OP_READ_RSP 0xb
#define ATT_OP_READ_BLOB_REQ 0xc
#define ATT_OP_READ_BLOB_RSP 0xd
#define ATT_OP_READ_MULTI_REQ 0xe
#define ATT_OP_READ_MULTI_RSP 0xf
#define ATT_OP_READ_BY_GROUP_TYPE_REQ 0x10
#define ATT_OP_READ_BY_GROUP_TYPE_RSP 0x11
#define ATT_OP_WRITE_REQ 0x12
#define ATT_OP_WRITE_RSP 0x13
#define ATT_OP_PREPARE_WRITE_REQ 0x16
#define ATT_OP_PREPARE_WRITE_RSP 0x17
#define ATT_OP_EXECUTE_WRITE_REQ 0x18
#define ATT_OP_EXECUTE_WRITE_RSP 0x19

#define ATT_OP_HANDLE_NTF 0x1b
#define ATT_OP_HANDLE_IND 0x1d
#define ATT_OP_HANDLE_CFM 0x1e

#define ATT_OP_READ_MULTI_VAR_REQ 0x20
#define ATT_OP_READ_MULTI_VAR_RSP 0x21

#define ATT_OP_MULTI_HANDLE_NTF 0x23
#define ATT_OP_WRITE_CMD 0x52
#define ATT_OP_WRITE_SGN_CMD 0xd2

#define ATT_ERR_INVALID_HANDLE 0x01
#define ATT_ERR_READ_NOT_PERMITTED 0x02
#define ATT_ERR_WRITE_NOT_PERMITTED 0x03
#define ATT_ERR_INVALID_PDU 0x04
#define ATT_ERR_INSUFFICIENT_AUTHENTICATION 0x05
#define ATT_ERR_REQUEST_NOT_SUPPORTED 0x06
#define ATT_ERR_INVALID_OFFSET 0x07
#define ATT_ERR_INSUFFICIENT_AUTHORIZATION 0x08
#define ATT_ERR_PREPARE_QUEUE_FULL 0x09
#define ATT_ERR_ATTRIBUTE_NOT_FOUND 0x0a
#define ATT_ERR_ATTRIBUTE_NOT_LONG 0x0b
#define ATT_ERR_ENC_KEY_SIZE_TOO_SHORT 0x0c
#define ATT_ERR_INVALID_ATTRIBUTE_VALUE_LENGTH 0x0d
#define ATT_ERR_UNLIKELY_ERROR 0x0e
#define ATT_ERR_INSUFFICIENT_ENCRYPTION 0x0f
#define ATT_ERR_UNSUPPORTED_GROUP_TYPE 0x10
#define ATT_ERR_INSUFFICIENT_RESOURCES 0x11
#define ATT_ERR_DATABASE_OUT_OF_SYNC 0x12
#define ATT_ERR_VALUE_NOT_ALLOWED 0x13

#define ATT_OPC_METHOD_MSK 0x3f

#define ATT_MTU_MIN_LE 23 /* Actually specified by GATT */
#define ATT_VAL_LEN_MAX (512) /* max length of attribute value */
#define ATT_PDU_MAX (512 + 5)
#define ATT_TIMO     30 /* Time out for transactions (s) */
#define ATT_READ_TYPE_REQ_MAX (1 + 2 + 2 + 16) /* Opcode, start, end, 128-bit UUID */

typedef void att_notify_cb_t(void *ctx, uint16_t handle, const uint8_t *val,
		size_t len, bool truncated);
struct att_session;
struct att_info {
	uint16_t handle;
	uuid_t uuid;
};

struct att_range {
	uint16_t start; /* spec: Found Attribute Handle */
	uint16_t end;   /* spec: Group End Handle */
};

/* used for iterating ATT_READ_BY_TYPE_RSP and  ATT_READ_BY_GROUP_TYPE_RSP */
struct att_dlist_iter {
	const uint8_t *p;
	size_t left, esize, hsize;
};

struct att_dlist_entry {
	uint16_t start;
	uint16_t end;
	const uint8_t *value;
	size_t len;
};

struct att_multiv_iter {
	const uint8_t *p;
	size_t left;
};

struct att_multiv_entry {
	const uint8_t *value;
	size_t len;
	bool truncated;
};

struct att_session * att_open(bdaddr_t const *l, bdaddr_t const *r, uint8_t bdaddr_type);
void att_close(struct att_session *ss);
int att_set_notify_cb(struct att_session *ss, att_notify_cb_t *cb, void *ctx);
int att_process(struct att_session *ss);

int att_exchange_mtu(struct att_session *ss, uint16_t mtu);
ssize_t att_find_info(struct att_session *ss, uint16_t hstart, uint16_t hend, struct att_info *info, size_t ninfo);
ssize_t att_find_by_type_value(struct att_session *ss, uint16_t hstart, uint16_t hend, const uuid_t *type, const void *val, size_t nval, struct att_range *hinfo, size_t nhinfo);

ssize_t att_read_by_type(struct att_session *ss, uint16_t hstart, uint16_t hend, const uuid_t *type, uint8_t *buf, size_t nbuf);
ssize_t att_read(struct att_session *ss, uint16_t handle, void *buf, size_t nbuf);
ssize_t att_read_blob(struct att_session *ss, uint16_t handle, uint16_t offset, void *buf, size_t nbuf);
ssize_t att_read_multi(struct att_session *ss, const uint16_t *handle, size_t nhandle, void *buf, size_t nbuf);
ssize_t att_read_by_group_type(struct att_session *ss, uint16_t hstart, uint16_t hend, const uuid_t *type, uint8_t *buf, size_t nbuf);
ssize_t att_read_multi_var(struct att_session *ss, const uint16_t *handles, size_t nhandles, void *buf, size_t nbuf);

int att_write(struct att_session *ss, uint16_t handle, const void *val, size_t nval);
int att_write_cmd(struct att_session *ss, uint16_t handle, const void *val, size_t nval);
int att_prepare_write(struct att_session *ss, uint16_t handle, uint16_t offset, const void *val, size_t nval);
int att_execute_write(struct att_session *ss, bool commit);

int att_getmtu(struct att_session *ss);
int att_geterror(struct att_session *ss, uint8_t *err, uint16_t *handle);
const char * att_strerror(uint8_t code);

int att_dlist_iter_init(struct att_dlist_iter *it, const uint8_t *pdu, size_t npdu);
int att_dlist_iter_next(struct att_dlist_iter *it, struct att_dlist_entry *e);
int att_multiv_iter_init(struct att_multiv_iter *it, const uint8_t *pdu, size_t npdu);
int att_multiv_iter_next(struct att_multiv_iter *it, struct att_multiv_entry *e);

#endif /* _ATT_H_ */
