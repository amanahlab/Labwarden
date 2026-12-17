# Changelog

## [0.7.0](https://github.com/coronas2k/labwarden/compare/v0.6.0...v0.7.0) (2026-12-17)


### Features

* **store,api:** add Store.StreamFindings for single-snapshot CSV export ([e598ae3](https://github.com/coronas2k/labwarden/commit/e598ae3f3423fb37a16a23ef077f92ee95c7b680))


### Bug Fixes

* **jobs,store,api:** chunk InsertMany counts, handle malformed last_run and check CSV flush errors ([6591e51](https://github.com/coronas2k/labwarden/commit/6591e5195677ab8a300272e272d485df5ad203c2))
* **server:** track housekeeping on shutdown, checkpoint WAL on close and set stop_grace_period ([be5cfaf](https://github.com/coronas2k/labwarden/commit/be5cfaf4538a15b33c58ec3d39ccea9e900d4b93))
* **sqlite:** harden DSN configuration, auth write contention, input bounds and shutdown checkpointing ([2fc6112](https://github.com/coronas2k/labwarden/commit/2fc6112f08bb471cfa8428253d6ddabf9126e417))
* **store,api:** make triage validation and run-end image updates atomic ([4686b55](https://github.com/coronas2k/labwarden/commit/4686b554a34fb1a6d3c87ad97784a715a7c5a2db))
* **store,api:** reject oversized target lists, use json_each for IN lists and delimit Summary distinct key ([c7b013c](https://github.com/coronas2k/labwarden/commit/c7b013c1e304211d3b4ced8d4dd83807f6055db2))
* **store,jobs,api:** resolve relative SQLite paths, cut clean() on UTF-8 boundaries and allow error runs with oversized target lists ([0b0522e](https://github.com/coronas2k/labwarden/commit/0b0522e34db7d4b27d920f4f8cd4f576d0cf842e))
* **store,jobs:** fix SQLite DSN pragma order, txlock, pool sizing and URI encoding ([cec2301](https://github.com/coronas2k/labwarden/commit/cec2301fc94feadad5fbc26f070f8ebb3b546256))
* **store:** harden lazy stats_daily refresh and drop redundant findings_scan ([3e1af18](https://github.com/coronas2k/labwarden/commit/3e1af18ba42ec08713ca75c73b82d27eae0f90e3))
* **store:** throttle auth telemetry writes and check rows.Err in ingest/images ([59c685e](https://github.com/coronas2k/labwarden/commit/59c685e5d947cb5e6e1dedea579940860b3f864d))


### Performance

* **jobs:** batch fan-out with deduplicated InsertMany and relax scan pollInterval ([c87fe65](https://github.com/coronas2k/labwarden/commit/c87fe65121300297c90650c26afb9da34687a8ae))
* **store,api,jobs:** read-only snapshots, query optimizations, streaming CSV export, and River batching ([562abc1](https://github.com/coronas2k/labwarden/commit/562abc15b04148052e07cd6d4f384ec51e4cbb78))
* **store:** add migration 14 indexes and periodic PRAGMA optimize ([bd0b190](https://github.com/coronas2k/labwarden/commit/bd0b19067da0f7e9f529301c67ed07a63382a4fa))
* **store:** decouple stats_daily refresh and gate unused ingest writes ([bcaa5ed](https://github.com/coronas2k/labwarden/commit/bcaa5eddd8b3b32b1fda6506c6eef7642a08a573))
* **store:** decouple stats_daily refresh, add migration 14 indexes, and make triage/run-end atomic ([080f6b7](https://github.com/coronas2k/labwarden/commit/080f6b733d295f63fc1ee2cd2c0ae1535d5954f5))
* **store:** use read-only snapshots and eliminate redundant query work ([ffb40fe](https://github.com/coronas2k/labwarden/commit/ffb40fe48de2c4fd709f643cfa846cf672f87897))

## [0.6.0](https://github.com/coronas2k/labwarden/compare/v0.5.0...v0.6.0) (2026-12-16)


### Features

* add bearer-protected Prometheus /metrics endpoint ([38a9b86](https://github.com/coronas2k/labwarden/commit/38a9b86a2e3f906ba2d499228625018af7314640))
* add bearer-protected Prometheus /metrics endpoint ([280334b](https://github.com/coronas2k/labwarden/commit/280334b32ac33034f217dcb51f59d39904c3864b)), closes [#85](https://github.com/coronas2k/labwarden/issues/85)
* add fleet-wide package inventory search from stored SBOMs ([ec8dabd](https://github.com/coronas2k/labwarden/commit/ec8dabd393933d084822d10ef49e8a3d4891b893))
* add fleet-wide package inventory search from stored SBOMs ([7411b61](https://github.com/coronas2k/labwarden/commit/7411b619122829c7d03c249965d4e2f4cecba85f)), closes [#84](https://github.com/coronas2k/labwarden/issues/84)
* add OS and container base-image end-of-life (EOL) tracking ([63e6fd6](https://github.com/coronas2k/labwarden/commit/63e6fd605e552bab51488b10781db6322db81b81))
* add OS and container base-image end-of-life (EOL) tracking ([be1d56d](https://github.com/coronas2k/labwarden/commit/be1d56d0cba6d3a4d860caf433df3448d80d80b6)), closes [#86](https://github.com/coronas2k/labwarden/issues/86)
* add scoped read-only API tokens (vxr_) ([d61c710](https://github.com/coronas2k/labwarden/commit/d61c710311ac34e38c3b28f1c35a3bc7f1b3ea6e))
* add scoped read-only API tokens (vxr_) ([d5190e9](https://github.com/coronas2k/labwarden/commit/d5190e9085ee727a6b0582b9c282f461bcb3273f)), closes [#85](https://github.com/coronas2k/labwarden/issues/85)
* add streaming Syft JSON SBOM export per target ([3d018da](https://github.com/coronas2k/labwarden/commit/3d018dab9882e6942cd530ba741c05702c0bc8df))
* add streaming Syft JSON SBOM export per target ([dd019b1](https://github.com/coronas2k/labwarden/commit/dd019b1de0aeaea93092ee99b22dd4ba304f266d)), closes [#84](https://github.com/coronas2k/labwarden/issues/84)


### Bug Fixes

* abort HTTP transfer when SBOM streaming fails ([1018002](https://github.com/coronas2k/labwarden/commit/10180025004380d45c79fb464507450340b44ad3))
* guard rematch against superseded SBOMs and test corrupt export stream ([dd13c16](https://github.com/coronas2k/labwarden/commit/dd13c1673ff6eda049f1aedc36c8350d4e4f5ca3))
* handle Grype distro aliases, SLES cycles, digest fallback and EOL badges ([a55f879](https://github.com/coronas2k/labwarden/commit/a55f879d003928c3c81b6d45dc67aff9aa1bcf5f))
* preserve dotted EOL cycles, propagate GetHost errors, avoid redundant Summary EOL work ([f582808](https://github.com/coronas2k/labwarden/commit/f5828088e5c10e39d870a6767433307a62767706))
* preserve UTC calendar day in shortDate and reject invalid calendar dates ([dde67b8](https://github.com/coronas2k/labwarden/commit/dde67b87411fd0747ebbe178ac8b660628b4dbe9))
* preserve UTC calendar day in shortDate and reject rolled-over triage dates ([8cda534](https://github.com/coronas2k/labwarden/commit/8cda534b7caad4c742d586c3948abc583ed385aa))
* preserve valid package indexes, prioritize exact matches and clear version drafts ([23c9618](https://github.com/coronas2k/labwarden/commit/23c9618216e534e5d34de1fea1966de9058658ec))
* propagate api token lookup errors and bound usage writes strictly by time ([8d79f04](https://github.com/coronas2k/labwarden/commit/8d79f0460bd6abe71afc7d39d61878118e83770b))
* read metrics in one snapshot and enforce Bearer lockout rules ([f08aa1e](https://github.com/coronas2k/labwarden/commit/f08aa1e1c7e264d09a336926cade66164ce4c46c))
* scope inventory drill-down by version, skip identical re-index, clear pending drafts ([185b803](https://github.com/coronas2k/labwarden/commit/185b8032aa4d0b2c80dcc418806a1c294cc08a8c))

## [0.5.0](https://github.com/amanahlab/Labwarden/compare/v0.4.0...v0.5.0) (2026-12-12)


### Features

* add alert coalescing, scoping filters, digests and operational alerts ([ecf634e](https://github.com/amanahlab/Labwarden/commit/ecf634ecde85fde0c5a221e0a55a1aed154e235d))
* add alert coalescing, scoping filters, digests and operational alerts ([235e36f](https://github.com/amanahlab/Labwarden/commit/235e36f2ffd1990ab13bf6184b8e7a7de10a0e49)), closes [#80](https://github.com/amanahlab/Labwarden/issues/80)
* add expiring, scoped and bulk triage with exceptions view ([c12105d](https://github.com/amanahlab/Labwarden/commit/c12105dba02d2344bea45b9a64cc2a31bcd6d521))
* add expiring, scoped and bulk triage with exceptions view ([fb8e4bf](https://github.com/amanahlab/Labwarden/commit/fb8e4bfabfd8ea9b44c40764aec9f4181cad393d)), closes [#83](https://github.com/amanahlab/Labwarden/issues/83)
* add remediation-first by-package vulnerability view ([8eb4c09](https://github.com/amanahlab/Labwarden/commit/8eb4c093ad4401f559c4c8c433168ab84bbd0cc9))
* add remediation-first by-package vulnerability view ([521847e](https://github.com/amanahlab/Labwarden/commit/521847e51456bf6709ce544c38c2a2861841d953)), closes [#82](https://github.com/amanahlab/Labwarden/issues/82)
* add scan diff view and first-seen/package filters ([4241860](https://github.com/amanahlab/Labwarden/commit/4241860e523ff13719053330fa20932a5304bbb0))
* add scan diff view and first-seen/package filters ([a324f52](https://github.com/amanahlab/Labwarden/commit/a324f525008729207ae9ce9121d389c0e27a3830)), closes [#81](https://github.com/amanahlab/Labwarden/issues/81)
* link running container images to vulnerability findings ([686baef](https://github.com/amanahlab/Labwarden/commit/686baef5f1beeffcf92c7738d4c04f7a28672069))
* link running container images to vulnerability findings ([ec01408](https://github.com/amanahlab/Labwarden/commit/ec014086361836f7f9e845fc0f5fc1f9d0532891)), closes [#79](https://github.com/amanahlab/Labwarden/issues/79)
* mark hosts that run an outdated agent ([dc9aa29](https://github.com/amanahlab/Labwarden/commit/dc9aa29fb07e87d12f1c4da806a91b7fb604229f))
* mark hosts that run an outdated agent ([d05f610](https://github.com/amanahlab/Labwarden/commit/d05f610fd71657b6b85f503c05c7cf6863ed675b))
* show the update command for an installed Linux agent in Settings ([38c33f9](https://github.com/amanahlab/Labwarden/commit/38c33f95de042180812f032eacc35e741a2f483e))
* **store:** add phase 1 schema migrations for image links, triage rules and alerts ([335d45d](https://github.com/amanahlab/Labwarden/commit/335d45dc5aa02914175426be1d7421a52f5d2a2e))
* **store:** add phase 1 schema migrations for image links, triage rules and alerts ([66308c6](https://github.com/amanahlab/Labwarden/commit/66308c6d5896f7e3720363e01d442bb127729a6d))


### Bug Fixes

* **deps:** bump golang image to 1.27.5 and fix shellcheck SC2115 ([d6a0a0b](https://github.com/amanahlab/Labwarden/commit/d6a0a0b3b3d13d708b9816bd182efdf90ddb7254))
* **deps:** bump golang image to 1.27.5 and guard rm -rf in agent-selftest ([485e4dd](https://github.com/amanahlab/Labwarden/commit/485e4dd162bb7194c25018f68be38ec1044edb0d))
* **deps:** bump the base-images group across 1 directory with 2 updates ([77d5aed](https://github.com/amanahlab/Labwarden/commit/77d5aed3c44abfb699cef925f4778d31fa06080c))
* **deps:** bump the base-images group across 2 directories with 1 update ([98bf77e](https://github.com/amanahlab/Labwarden/commit/98bf77e2371848bc513164588a28cd4dec30e3be))
* **deps:** bump the base-images group across 2 directories with 1 update ([e99771e](https://github.com/amanahlab/Labwarden/commit/e99771e91b01ca6eee6efccde74b6bb311479889))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([44f97c9](https://github.com/amanahlab/Labwarden/commit/44f97c997c66529065dd2465af94df513c07cea8))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([05c853f](https://github.com/amanahlab/Labwarden/commit/05c853fcf2e1db557539d42ee9b7fc653c184dd3))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([c950422](https://github.com/amanahlab/Labwarden/commit/c9504228972ac09f39a22aa46a921b2ddf5b079c))
* **deps:** bump the web group across 1 directory with 10 updates ([46c4aa8](https://github.com/amanahlab/Labwarden/commit/46c4aa80436193c8200381a273ce1eafc360dc4f))
* **deps:** bump the web group across 1 directory with 10 updates ([11c283f](https://github.com/amanahlab/Labwarden/commit/11c283fd250bd51b8d1541610f6e754be6bcd21b))
* **deps:** bump the web group across 1 directory with 5 updates ([a886c8d](https://github.com/amanahlab/Labwarden/commit/a886c8d25023109e4af952ee2186e893164876f7))
* **deps:** pin tecnativa/docker-socket-proxy to lts everywhere ([5558200](https://github.com/amanahlab/Labwarden/commit/5558200456d0adb9873356f830a4469ea78ee674))
* **deps:** pin the socket proxy to its lts image everywhere ([2d419a3](https://github.com/amanahlab/Labwarden/commit/2d419a381ec0f38468707db9018a65b6eee2ed69))
* explain a login whose session cookie the browser dropped ([688a9aa](https://github.com/amanahlab/Labwarden/commit/688a9aa97ad2b4f6011e9eb5bb4da400b68d2aba))
* explain a login whose session cookie the browser dropped ([21ff3c5](https://github.com/amanahlab/Labwarden/commit/21ff3c529e68b25efca525e7bf50e48d3b5a990b)), closes [#11](https://github.com/amanahlab/Labwarden/issues/11)
* keep an installed agent's settings when install.sh runs again ([29f4696](https://github.com/amanahlab/Labwarden/commit/29f46969b2321725d28e8f4d9d3d7892262e044a))
* keep an installed agent's settings when install.sh runs again ([fe966e0](https://github.com/amanahlab/Labwarden/commit/fe966e045e9e7e1c8c77da9365a1eb201591ca35))
* keep central scan targets and enrolled hosts from sharing a name ([3e7cf04](https://github.com/amanahlab/Labwarden/commit/3e7cf044abaf7e9703a0b0667a8032871f2abce9))
* keep central scan targets and enrolled hosts from sharing a name ([0e3941a](https://github.com/amanahlab/Labwarden/commit/0e3941aba159d97db8c10b75825dd43cd3435156)), closes [#9](https://github.com/amanahlab/Labwarden/issues/9)
* let a valid agent credential through while its address is locked out ([397449a](https://github.com/amanahlab/Labwarden/commit/397449ae081a319b6536f3ba1a1d28df81bf35e6))
* let a valid agent credential through while its address is locked out ([af53660](https://github.com/amanahlab/Labwarden/commit/af53660449585f5edf8a27f2c2a68fd9f2312bae)), closes [#8](https://github.com/amanahlab/Labwarden/issues/8)
* log a malformed X-Forwarded-For hop from a trusted proxy ([60cfe51](https://github.com/amanahlab/Labwarden/commit/60cfe51d5a1101f16773bf5d2e1104467671fcd7)), closes [#13](https://github.com/amanahlab/Labwarden/issues/13)
* name the Reset credential button as the dashboard shows it ([9ec56ec](https://github.com/amanahlab/Labwarden/commit/9ec56ecd62c82a2888beb3c0e05735ec3a297372)), closes [#18](https://github.com/amanahlab/Labwarden/issues/18)
* probe the configured listen address in the healthcheck ([52303b5](https://github.com/amanahlab/Labwarden/commit/52303b5d49ec74d5137241bd9a85ea9b59f2a0a0))
* probe the configured listen address in the healthcheck ([39d32ee](https://github.com/amanahlab/Labwarden/commit/39d32ee4a58f7ee83bac1c85a6fb49a58a48138a)), closes [#10](https://github.com/amanahlab/Labwarden/issues/10)
* report a failed container export instead of scanning an empty tree ([34ba666](https://github.com/amanahlab/Labwarden/commit/34ba6660d869e0b69185a9350d31250f33c44782))
* report a failed container export instead of scanning an empty tree ([d451f0c](https://github.com/amanahlab/Labwarden/commit/d451f0c0b059cccc4dacddff0454ea0d37edab6f)), closes [#66](https://github.com/amanahlab/Labwarden/issues/66)
* tell Docker agent users to drop the token placeholder when updating ([4df45d2](https://github.com/amanahlab/Labwarden/commit/4df45d217a6a547b0e560908e526f4daf1299f6e))


### Performance

* read the Grype DB's build date from its metadata instead of hashing it ([961b922](https://github.com/amanahlab/Labwarden/commit/961b9225cb1d2cc83f43afacd01a021064ca478e))
* read the Grype DB's build date from its metadata instead of hashing it ([78933ab](https://github.com/amanahlab/Labwarden/commit/78933ab7eb8a97ea541dbdb9e91c8f74e4f3c3a8))

## [0.4.0](https://github.com/amanahlab/Labwarden/compare/v0.3.0...v0.4.0) (2026-11-26)


### Features

* **agent:** report the LabWarden release version ([712744b](https://github.com/amanahlab/Labwarden/commit/712744b6cdcdacf3b85084a69ef68ebb71687cc9))
