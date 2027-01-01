# Changelog

## [0.2.2](https://github.com/bshaw/ses-lmtp-bridge/compare/v0.2.1...v0.2.2) (2027-01-01)


### Bug Fixes

* **deps:** update aws-sdk-go-v2 ([#109](https://github.com/bshaw/ses-lmtp-bridge/issues/109)) ([05919a0](https://github.com/bshaw/ses-lmtp-bridge/commit/05919a03082411f6276814556598cf986d15c54e))
* end stalled s3 object reads ([#110](https://github.com/bshaw/ses-lmtp-bridge/issues/110)) ([2dd54f4](https://github.com/bshaw/ses-lmtp-bridge/commit/2dd54f462d88c46be92f172e12cecd9d9a118176))
* trust deletes whose reply was lost ([#113](https://github.com/bshaw/ses-lmtp-bridge/issues/113)) ([1c66553](https://github.com/bshaw/ses-lmtp-bridge/commit/1c6655331ef2afb33635af0e326875b5eaeddf55))

## [0.2.1](https://github.com/bshaw/ses-lmtp-bridge/compare/v0.2.0...v0.2.1) (2026-12-25)


### Bug Fixes

* class a non-tls lmtp server as tls_policy ([#100](https://github.com/bshaw/ses-lmtp-bridge/issues/100)) ([481e562](https://github.com/bshaw/ses-lmtp-bridge/commit/481e56254ba37af65210e86607eb1cb34b4e57ea))
* omit absent values from bridge logs ([#102](https://github.com/bshaw/ses-lmtp-bridge/issues/102)) ([6f78cb5](https://github.com/bshaw/ses-lmtp-bridge/commit/6f78cb5a4e58e7276289eb5dde1c6a5073ad87a9))

## [0.2.0](https://github.com/bshaw/ses-lmtp-bridge/compare/v0.1.2...v0.2.0) (2026-12-22)


### Features

* drop the ses setup notification ([#90](https://github.com/bshaw/ses-lmtp-bridge/issues/90)) ([8557600](https://github.com/bshaw/ses-lmtp-bridge/commit/8557600b440df3ec226af1eddc66619e41a8fc44))

## [0.1.2](https://github.com/bshaw/ses-lmtp-bridge/compare/v0.1.1...v0.1.2) (2026-12-20)


### Bug Fixes

* wait for the new draft release ([#73](https://github.com/bshaw/ses-lmtp-bridge/issues/73)) ([330b868](https://github.com/bshaw/ses-lmtp-bridge/commit/330b868e3015fb606e2059270db879ae2fb26088))

## [0.1.1](https://github.com/bshaw/ses-lmtp-bridge/compare/v0.1.0...v0.1.1) (2026-12-19)


### Bug Fixes

* publish release images from a newer runner ([#71](https://github.com/bshaw/ses-lmtp-bridge/issues/71)) ([58bbde3](https://github.com/bshaw/ses-lmtp-bridge/commit/58bbde35b2db1b5cfb15537bafcc189a2318efcf))

## 0.1.0 (2026-12-19)


### Features

* add address package ([#17](https://github.com/bshaw/ses-lmtp-bridge/issues/17)) ([a367291](https://github.com/bshaw/ses-lmtp-bridge/commit/a36729129f46a7b2c1451466d62dd8e411f2b481))
* add bridge state machine ([#36](https://github.com/bshaw/ses-lmtp-bridge/issues/36)) ([d170fd6](https://github.com/bshaw/ses-lmtp-bridge/commit/d170fd69f29454d1b0617b62415ab646731c6da6))
* add config package ([#28](https://github.com/bshaw/ses-lmtp-bridge/issues/28)) ([796e450](https://github.com/bshaw/ses-lmtp-bridge/commit/796e450ce69e1f460881f7b1de570205294f7903))
* add lmtp client ([#22](https://github.com/bshaw/ses-lmtp-bridge/issues/22)) ([bd95eca](https://github.com/bshaw/ses-lmtp-bridge/commit/bd95eca5f4eb6785a23770b6695d4ac63e8decd4))
* add mailbox package ([#25](https://github.com/bshaw/ses-lmtp-bridge/issues/25)) ([07fff3c](https://github.com/bshaw/ses-lmtp-bridge/commit/07fff3c867da2dda7d41b1c18905668530957ab6))
* add obs logging, metrics and endpoints ([#34](https://github.com/bshaw/ses-lmtp-bridge/issues/34)) ([97c5416](https://github.com/bshaw/ses-lmtp-bridge/commit/97c5416d5b164241a84b2e7bad7f8ddea6b25c22))
* add pq-only aws client ([#30](https://github.com/bshaw/ses-lmtp-bridge/issues/30)) ([b9d454c](https://github.com/bshaw/ses-lmtp-bridge/commit/b9d454caa6a0a6b5d2d9787a0a5fab762414c5af))
* add progress tag codec ([#24](https://github.com/bshaw/ses-lmtp-bridge/issues/24)) ([b5db178](https://github.com/bshaw/ses-lmtp-bridge/commit/b5db1786e9cefabaf6c39ba87779edcd0dc3bb41))
* add s3 object store ([#32](https://github.com/bshaw/ses-lmtp-bridge/issues/32)) ([dc2ff5b](https://github.com/bshaw/ses-lmtp-bridge/commit/dc2ff5bd9b05970cf7b778275c2f8d678c1cdaac))
* add sesnotify package ([#20](https://github.com/bshaw/ses-lmtp-bridge/issues/20)) ([8162a9f](https://github.com/bshaw/ses-lmtp-bridge/commit/8162a9f144092ec2cbe048e7c04fb0b9c90cadf7))
* add sqs queue ([#33](https://github.com/bshaw/ses-lmtp-bridge/issues/33)) ([9d0721d](https://github.com/bshaw/ses-lmtp-bridge/commit/9d0721df4a971f07fe04590d400088c9b34d1235))
* add version-printing skeleton ([#11](https://github.com/bshaw/ses-lmtp-bridge/issues/11)) ([63d8a58](https://github.com/bshaw/ses-lmtp-bridge/commit/63d8a58c61a22c4d641e67ee39b0180b0f67d4a7))
* check queue retention at start-up ([#38](https://github.com/bshaw/ses-lmtp-bridge/issues/38)) ([a72d26d](https://github.com/bshaw/ses-lmtp-bridge/commit/a72d26d6504398308866e907e925b7ac8c3b5a3e))
* reject unlisted code points in recipients ([#21](https://github.com/bshaw/ses-lmtp-bridge/issues/21)) ([564b004](https://github.com/bshaw/ses-lmtp-bridge/commit/564b0044572fc76648c885bee8171574a63f376c))
* set bridge_redrive_by on dlq sends ([#39](https://github.com/bshaw/ses-lmtp-bridge/issues/39)) ([809bcac](https://github.com/bshaw/ses-lmtp-bridge/commit/809bcacd5a2c90753d2b9d5f16ed3bd39d46cc37))
* wire the bridge into main ([#37](https://github.com/bshaw/ses-lmtp-bridge/issues/37)) ([218ce69](https://github.com/bshaw/ses-lmtp-bridge/commit/218ce693ea8f7d069eafaa8d32109f9b146ce6d0))


### Bug Fixes

* bound the dot write by cancellation ([#35](https://github.com/bshaw/ses-lmtp-bridge/issues/35)) ([8d022c6](https://github.com/bshaw/ses-lmtp-bridge/commit/8d022c655a1a083a4548a88a9440d050b1ef5705))
* classify a cut-off response body as network ([#53](https://github.com/bshaw/ses-lmtp-bridge/issues/53)) ([492e963](https://github.com/bshaw/ses-lmtp-bridge/commit/492e9637dde30ae1a33b8b09c096db02709b31d8))
