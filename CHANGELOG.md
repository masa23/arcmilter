# Changelog

## [v1.0.2](https://github.com/masa23/arcmilter/compare/v1.0.1...v1.0.2) - 2026-12-01

- chore(deps): bump Songmu/tagpr from 1.21.0 to 1.21.1 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/81
- chore(deps): bump actions/upload-artifact from 4.6.2 to 7.0.1 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/82
- chore(deps): bump Songmu/tagpr from 1.21.1 to 1.21.2 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/84
- chore(deps): bump goreleaser/goreleaser-action from 7.2.3 to 7.3.0 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/86
- chore(deps): bump suzuki-shunsuke/pinact-action from 3.0.0 to 3.1.0 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/90
- chore(deps): bump Songmu/tagpr from 1.21.2 to 1.22.0 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/89
- chore(deps): bump actions/upload-artifact from 7.0.1 to 7.0.2 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/85
- chore(deps): bump actions/setup-go from 7.0.0 to 7.1.0 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/92
- mmauthをv1.1.3に更新し、DKIM2の検証・署名と転送対応を追加 by @masa23 in https://github.com/masa23/arcmilter/pull/91

## [v1.0.1](https://github.com/masa23/arcmilter/compare/v1.0.0...v1.0.1) - 2026-10-04

- テストを強化し子プロセスを含むカバレッジ計測を追加 by @masa23 in https://github.com/masa23/arcmilter/pull/79

## [v1.0.0](https://github.com/masa23/arcmilter/compare/v0.0.29...v1.0.0) - 2026-10-04

- GitHub Actions の参照を pinact で固定する by @masa23 in https://github.com/masa23/arcmilter/pull/60
- mainへのpushでもpinact検証を実行する by @masa23 in https://github.com/masa23/arcmilter/pull/62
- pinactを全PRで実行して必須チェック化に備える by @masa23 in https://github.com/masa23/arcmilter/pull/63
- GitHub ActionsをDependabotで定期更新する by @masa23 in https://github.com/masa23/arcmilter/pull/64
- 任意階層のローカルActionをpinactの検査対象にする by @masa23 in https://github.com/masa23/arcmilter/pull/68
- ローカルActionのDependabot更新範囲を検証する by @masa23 in https://github.com/masa23/arcmilter/pull/69
- Bump actions/setup-go from 5.6.0 to 7.0.0 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/65
- Bump actions/checkout from 4.4.0 to 7.0.1 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/66
- Bump goreleaser/goreleaser-action from 6.4.0 to 7.2.3 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/67
- Bump Songmu/tagpr from 1.20.1 to 1.20.3 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/71
- go-milterをv0.10.3に更新 by @masa23 in https://github.com/masa23/arcmilter/pull/72
- Bump Songmu/tagpr from 1.20.3 to 1.21.0 by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/73
- mmauthをv1.1.0に更新 by @masa23 in https://github.com/masa23/arcmilter/pull/74
- mmauth更新後のDKIM・ARC署名処理を修正 by @masa23 in https://github.com/masa23/arcmilter/pull/75
- mmauthをv1.1.1に更新 by @masa23 in https://github.com/masa23/arcmilter/pull/76
- Linuxのリリース対象をamd64・arm64に限定してビルド失敗を解消 by @masa23 in https://github.com/masa23/arcmilter/pull/77
- READMEにmmauthの使用を明記し、v1.0.0リリースを準備 by @masa23 in https://github.com/masa23/arcmilter/pull/78

## [v0.0.29](https://github.com/masa23/arcmilter/compare/v0.0.28...v0.0.29) - 2026-06-23

- 設定読み込みを整理し署名処理のガードを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/57
- milter の子プロセス管理と複数 RCPT 時の署名処理を修正 by @masa23 in https://github.com/masa23/arcmilter/pull/59

## [v0.0.28](https://github.com/masa23/arcmilter/compare/v0.0.27...v0.0.28) - 2026-05-22
- update auto restart by @masa23 in https://github.com/masa23/arcmilter/pull/55

## [v0.0.27](https://github.com/masa23/arcmilter/compare/v0.0.26...v0.0.27) - 2026-04-04
- mmauth v1.0.8 にバージョンアップ by @masa23 in https://github.com/masa23/arcmilter/pull/52

## [v0.0.26](https://github.com/masa23/arcmilter/compare/v0.0.25...v0.0.26) - 2026-03-17
- 署名対象ドメインの柔軟性を向上 by @masa23 in https://github.com/masa23/arcmilter/pull/50

## [v0.0.25](https://github.com/masa23/arcmilter/compare/v0.0.24...v0.0.25) - 2026-03-17
- update mmauth 1.0.7 by @masa23 in https://github.com/masa23/arcmilter/pull/48

## [v0.0.24](https://github.com/masa23/arcmilter/compare/v0.0.23...v0.0.24) - 2026-01-23
- Bump golang.org/x/crypto from 0.37.0 to 0.45.0 in the go_modules group across 1 directory by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/45
- Version UP package mmauth 1.0.6 by @masa23 in https://github.com/masa23/arcmilter/pull/47

## [v0.0.23](https://github.com/masa23/arcmilter/compare/v0.0.22...v0.0.23) - 2025-11-18
- mmauth update by @masa23 in https://github.com/masa23/arcmilter/pull/43

## [v0.0.22](https://github.com/masa23/arcmilter/compare/v0.0.21...v0.0.22) - 2025-09-30

## [v0.0.21](https://github.com/masa23/arcmilter/compare/v0.0.20...v0.0.21) - 2025-09-30
- mmauth v1.0.3 update by @masa23 in https://github.com/masa23/arcmilter/pull/37
- tagprに対応 by @masa23 in https://github.com/masa23/arcmilter/pull/38
- テストに使うgoのバージョン間違いを修正 by @masa23 in https://github.com/masa23/arcmilter/pull/39
- update by @masa23 in https://github.com/masa23/arcmilter/pull/40

## [v0.0.20](https://github.com/masa23/arcmilter/compare/v0.0.19...v0.0.20) - 2025-09-06
- delete pr-agent by @masa23 in https://github.com/masa23/arcmilter/pull/35

## [v0.0.19](https://github.com/masa23/arcmilter/compare/v0.0.18...v0.0.19) - 2025-05-01
- golangを1.24にアップデート by @masa23 in https://github.com/masa23/arcmilter/pull/34

## [v0.0.18](https://github.com/masa23/arcmilter/compare/v0.0.17...v0.0.18) - 2025-05-01
- mmauthを分離 by @masa23 in https://github.com/masa23/arcmilter/pull/33

## [v0.0.17](https://github.com/masa23/arcmilter/compare/v0.0.16...v0.0.17) - 2025-01-29
- ARC署名が不完全な場合にnilのパターンで落ちる不具合を修正 by @masa23 in https://github.com/masa23/arcmilter/pull/29
- DKIMのheader.goのテストを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/30
- mmauthに含まれるdkim,arc固有のヘッダ処理をarc,dkimパッケージに移動 by @masa23 in https://github.com/masa23/arcmilter/pull/28

## [v0.0.16](https://github.com/masa23/arcmilter/compare/v0.0.15...v0.0.16) - 2024-12-30
- Bump golang.org/x/crypto from 0.16.0 to 0.31.0 in the go_modules group across 1 directory by @dependabot[bot] in https://github.com/masa23/arcmilter/pull/26
- update golang.org/x/net by @masa23 in https://github.com/masa23/arcmilter/pull/27

## [v0.0.15](https://github.com/masa23/arcmilter/compare/v0.0.14...v0.0.15) - 2024-11-29
- mmauth.NewMMAuth()のタイミングを修正・子プロセス異常終了時に自動起動を追加 by @masa23 in https://github.com/masa23/arcmilter/pull/25

## [v0.0.14](https://github.com/masa23/arcmilter/compare/v0.0.13...v0.0.14) - 2024-11-25
- Verifyでpanicする不具合を修正 by @masa23 in https://github.com/masa23/arcmilter/pull/24

## [v0.0.13](https://github.com/masa23/arcmilter/compare/v0.0.12...v0.0.13) - 2024-10-30
- parseMailでエラーが発生するとWriteがブロックする問題の修正 by @masa23 in https://github.com/masa23/arcmilter/pull/23

## [v0.0.12](https://github.com/masa23/arcmilter/compare/v0.0.11...v0.0.12) - 2024-10-30
- test:mmauthのheaderテストを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/21
- ParseError周りのエラーハンドリングを修正 by @masa23 in https://github.com/masa23/arcmilter/pull/22

## [v0.0.11](https://github.com/masa23/arcmilter/compare/v0.0.10...v0.0.11) - 2024-10-29
- pipeがcloseされないケースがあるのを修正 by @masa23 in https://github.com/masa23/arcmilter/pull/20

## [v0.0.10](https://github.com/masa23/arcmilter/compare/v0.0.9...v0.0.10) - 2024-10-16
- ARC-Authcation-ResultのSPFのmessageがtypoしているのを修正 by @masa23 in https://github.com/masa23/arcmilter/pull/19

## [v0.0.9](https://github.com/masa23/arcmilter/compare/v0.0.8...v0.0.9) - 2024-10-12
- fix ARCSign Selector hard code by @masa23 in https://github.com/masa23/arcmilter/pull/18

## [v0.0.8](https://github.com/masa23/arcmilter/compare/v0.0.7...v0.0.8) - 2024-10-08
- Fix ed25519 by @masa23 in https://github.com/masa23/arcmilter/pull/16

## [v0.0.7](https://github.com/masa23/arcmilter/compare/v0.0.6...v0.0.7) - 2024-09-30
- DKIMのLimitがある場合のBodyHashへの指定漏れを修正 by @masa23 in https://github.com/masa23/arcmilter/pull/14
- config_test.goを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/15

## [v0.0.6](https://github.com/masa23/arcmilter/compare/v0.0.5...v0.0.6) - 2024-09-18
- MilterListenのOwnerとGroup指定ができるように変更 by @masa23 in https://github.com/masa23/arcmilter/pull/13

## [v0.0.5](https://github.com/masa23/arcmilter/compare/v0.0.4...v0.0.5) - 2024-08-27
- Milterとしての応答をチェックするテストと不具合修正 by @masa23 in https://github.com/masa23/arcmilter/pull/8
- README update by @masa23 in https://github.com/masa23/arcmilter/pull/9

## [v0.0.4](https://github.com/masa23/arcmilter/compare/v0.0.3...v0.0.4) - 2024-08-21
- test:checkPidFileをテストしやすく修正し、testを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/3
- test:実行テストを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/5
- feat:localから送信の際にARC署名を付与しないよう変更 by @masa23 in https://github.com/masa23/arcmilter/pull/6
- logrotateを追加 by @masa23 in https://github.com/masa23/arcmilter/pull/7

## [v0.0.3](https://github.com/masa23/arcmilter/compare/v0.0.2...v0.0.3) - 2024-08-18
- fix:DKIM署名が正常に行われない不具合を修正 by @masa23 in https://github.com/masa23/arcmilter/pull/2

## [v0.0.2](https://github.com/masa23/arcmilter/compare/v0.0.1...v0.0.2) - 2024-08-17
- ci:CREDITSを配布に含むよう修正 by @masa23 in https://github.com/masa23/arcmilter/pull/1

## [v0.0.1](https://github.com/masa23/arcmilter/commits/v0.0.1) - 2024-08-17
