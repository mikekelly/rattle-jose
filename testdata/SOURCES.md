# Test data sources

| Files | Source | Licence | What was extracted |
|---|---|---|---|
| `rfc9964/ml-dsa-44.json`, `rfc9964/ml-dsa-65.json`, `rfc9964/ml-dsa-87.json` | RFC 9964, Appendix A.1 (Figures 3, 4, 5), text file SHA-256 `8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf` | IETF Trust Legal Provisions: code components under the Revised BSD License (TLP §4.e); copyright, licence and disclaimer in [rfc9964/LICENSE.md](rfc9964/LICENSE.md), which also lists the KATs derived from them | Each figure's JSON, unchanged but for the line breaks that the RFC's layout inserts inside long strings (`rfc9964/extract.py`): `jwk` (`kid`, `kty`, `alg`, `pub`, `priv`), the compact `jws`, `raw_public_key`, `raw_to_be_signed`, `raw_signature`, `priv`. |
