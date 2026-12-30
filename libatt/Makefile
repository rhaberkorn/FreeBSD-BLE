LIB=att
PREFIX?= /usr/local 
#BINDIR= ${PREFIX}/sbin
MANDIR= ${PREFIX}/man/man
LIBDIR= ${PREFIX}/lib
SRCS=att.c
CFLAGS+= -I${PREFIX}/include -Wall -pedantic -fPIC
LDFLAGS+= -L${PREFIX}/lib
LDADD=-lbluetooth -lcrypto
MK_MAN=no
.if !defined(WITHOUT_DEBUG)
CFLAGS+= -g
.endif
.include <bsd.lib.mk>
