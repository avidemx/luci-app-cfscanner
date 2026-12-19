# Upstream and licensing

The scanner engine is derived from the Go implementation in
[MortezaBashsiz/CFScanner](https://github.com/MortezaBashsiz/CFScanner), distributed
under GPL-3.0. The upstream source snapshot used for this port is included in
`backend/golang`; modifications for service operation and OpenWrt writable
paths are maintained in this repository.

The original project's GPL-3.0 license is retained in [LICENSE](LICENSE).
The Go module manifest and checksums are retained under `backend/golang`.
Direct Go dependencies include Cobra (Apache-2.0) and Xray-core (MPL-2.0).
The upstream keyboard listener dependency has been removed from this port.
Review transitive dependency license terms in the corresponding module metadata
before redistributing modified dependency sources or binaries.
