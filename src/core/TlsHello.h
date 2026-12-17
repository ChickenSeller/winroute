#pragma once

#include <QByteArray>
#include <QString>

// Reads the server name (SNI) from the start of a TLS connection: the name the
// client asks for, and so the name the certificate must be valid for. Used by
// HTTPS decryption to mint the leaf certificate for the right host, since an
// IP address shared by several sites (a CDN, or www. and down. of one site)
// does not say which one the client means.
namespace tlshello {

enum class Result {
    NeedMore,   // the ClientHello is not complete yet
    NotTls,     // not a TLS ClientHello
    Done,       // parsed; *serverName is the SNI host, or empty when none is sent
};

// `data` is what the client has sent so far (not consumed). The ClientHello
// may span several TLS records; they are joined.
Result serverName(const QByteArray &data, QString *serverName);

// Whether a connection whose client has sent `data` so far starts with a TLS
// handshake record (0x16 0x03 ..): Done if it does, NotTls if not, NeedMore
// until two bytes have come. HTTPS decryption decides by this rather than by
// port, so TLS on any port is decrypted and anything else passes as it is.
Result startsWithTls(const QByteArray &data);

} // namespace tlshello
