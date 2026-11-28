# Changelog

## [0.5.0](https://github.com/amanahlab/Labwarden/compare/v0.4.0...v0.5.0) (2026-11-28)


### Features

* mark hosts that run an outdated agent ([dc9aa29](https://github.com/amanahlab/Labwarden/commit/dc9aa29fb07e87d12f1c4da806a91b7fb604229f))
* mark hosts that run an outdated agent ([d05f610](https://github.com/amanahlab/Labwarden/commit/d05f610fd71657b6b85f503c05c7cf6863ed675b))
* show the update command for an installed Linux agent in Settings ([38c33f9](https://github.com/amanahlab/Labwarden/commit/38c33f95de042180812f032eacc35e741a2f483e))


### Bug Fixes

* **deps:** bump the base-images group across 1 directory with 2 updates ([77d5aed](https://github.com/amanahlab/Labwarden/commit/77d5aed3c44abfb699cef925f4778d31fa06080c))
* **deps:** bump the go-modules group across 1 directory with 2 updates ([c950422](https://github.com/amanahlab/Labwarden/commit/c9504228972ac09f39a22aa46a921b2ddf5b079c))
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
