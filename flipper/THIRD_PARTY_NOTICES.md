# Third-party software

Null includes the source and public headers needed from BearSSL 0.6, by Thomas Pornin, distributed under the MIT license.

- Upstream: https://www.bearssl.org/
- Source archive: https://www.bearssl.org/bearssl-0.6.tar.gz
- SHA-256 of the upstream archive: `6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14`
- Original licence: [lib/bearssl/LICENSE.txt](lib/bearssl/LICENSE.txt)

The included BearSSL source and headers are unmodified. Only the subset required to compile Null is included. The original copyright and licence notices are preserved.

The Flipper firmware and SDK are separate dependencies obtained by the official build tool. OpenSSL is an optional dependency for desktop tests only; it is not linked into the Flipper application.
