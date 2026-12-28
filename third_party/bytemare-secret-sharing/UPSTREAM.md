# Local upstream fork

- Upstream: `github.com/bytemare/secret-sharing`
- Version: `v0.8.1-0.20260608010144-f8126702fd4d`
- Module checksum: `h1:ERT93hL1Y+oLxhKaFtfaQ2fB7LrSdnDIw3tcvt1OwB0=`
- Local delta: add `(*keys.KeyShare).Clear()` to zeroize the stored secret scalar and make the share unusable; add a regression test that inspects the stored scalar directly.

Keep this fork narrowly scoped. When upstream provides an equivalent zeroization API, rebase or remove the local replacement and retain the regression test against the upstream implementation.
