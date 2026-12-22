# Changelog

## [0.6.0](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.5.0...v0.6.0) (2026-12-22)


### Added

* block devices on RDK-B through its own parental control table ([#18](https://github.com/cpecontainers/app-sample-parental-control/issues/18)) ([6ddec4e](https://github.com/cpecontainers/app-sample-parental-control/commit/6ddec4e47bff64a90aaf39db5b7bceefab3b936d))

## [0.5.0](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.4.1...v0.5.0) (2026-12-22)


### Added

* schedules in Device.Schedules on TR-181 2.17 gateways, and a household in three messages ([#16](https://github.com/cpecontainers/app-sample-parental-control/issues/16)) ([87ba95a](https://github.com/cpecontainers/app-sample-parental-control/commit/87ba95acb90319b6ff593e3719d32d9f5f79ba05))

## [0.4.1](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.4.0...v0.4.1) (2026-12-22)


### Fixed

* stop when the gateway stops the app, on every runtime ([#14](https://github.com/cpecontainers/app-sample-parental-control/issues/14)) ([316561a](https://github.com/cpecontainers/app-sample-parental-control/commit/316561ab55d3644b482a077064892ec4dc8ae71f))

## [0.4.0](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.3.0...v0.4.0) (2026-12-16)


### Added

* a linux/mips64 build, for big-endian Octeon gateways ([#12](https://github.com/cpecontainers/app-sample-parental-control/issues/12)) ([c9d5952](https://github.com/cpecontainers/app-sample-parental-control/commit/c9d59527c44135e4fff81406024a48141b7227c7))

## [0.3.0](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.2.1...v0.3.0) (2026-12-12)


### Added

* every release carries RDK-B bundles for arm64 and armv7 ([#10](https://github.com/cpecontainers/app-sample-parental-control/issues/10)) ([ca157d0](https://github.com/cpecontainers/app-sample-parental-control/commit/ca157d09f4f8d57eb32e33217ebb0587d417e6a8))

## [0.2.1](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.2.0...v0.2.1) (2026-12-12)


### Fixed

* a scheduled block is written as TR-181 defines it, so the device is free outside its blocked hours ([#8](https://github.com/cpecontainers/app-sample-parental-control/issues/8)) ([023a80f](https://github.com/cpecontainers/app-sample-parental-control/commit/023a80f76d952a2e6bbc30d27bfaf012e8231921))

## [0.2.0](https://github.com/cpecontainers/app-sample-parental-control/compare/v0.1.1...v0.2.0) (2026-12-12)


### Added

* the image and the manifest are published as cpecontainers ([#6](https://github.com/cpecontainers/app-sample-parental-control/issues/6)) ([04f9ee1](https://github.com/cpecontainers/app-sample-parental-control/commit/04f9ee1eb038b170f65059ba9b66a909070d404f))

## [0.1.1](https://github.com/broadbandhub/app-sample-parental-control/compare/v0.1.0...v0.1.1) (2026-12-12)


### Fixed

* tag each architecture's image by itself, for pullers that cannot read an index ([#4](https://github.com/broadbandhub/app-sample-parental-control/issues/4)) ([2c35300](https://github.com/broadbandhub/app-sample-parental-control/commit/2c35300d6c255f3e193fbb7a93edf22f9f048657))

## 0.1.0 (2026-12-11)


### Added

* per-device access rules from a policy service, written to the gateway's access control table ([#1](https://github.com/broadbandhub/app-sample-parental-control/issues/1)) ([a009f5d](https://github.com/broadbandhub/app-sample-parental-control/commit/a009f5d220ebbeb2f5b126d1b42e5801c464c015))
