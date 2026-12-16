# amd64 専用ホストと Deception Lite の観測設計

設計案。対象は Linux amd64 上の AZ-06 と、AZ-06 のパッケージを Web 限定に縮小した構成。既存の参照パッケージは nginx による静的 Web 環境を提供する。Cowrie は未署名の実験構成で、実測の範囲は下記のラボ記録に示す。[参照パッケージ](../examples/packages/municipal-linux-v1/package.yaml) · [実装状況](implementation-status.md)

## 専用ホストで観測する行動

架空の組織のイントラサイトと保守用 Linux ホストを一組として提示する。nginx の保守案内にはパッケージ固有の合成 URL と保守ホスト名を置く。Cowrie の SSH バナー、模擬ファイルの所有者、ディレクトリと文書の内容には同じ組織設定を使う。観測したいのは、手掛かりへの接触、その後の認証試行、模擬シェルでの探索、合成ファイルへの到達である。[local canary の設計](local-canaries.md) · [Cowrie の模擬シェル](https://github.com/cowrie/cowrie)

新しい版の基底パッケージに nginx と Cowrie を独立したコンポーネントとして宣言し、Cowrie は省略可能にする。Compose は署名・検証済みパッケージのイメージをダイジェスト指定で起動する。Cowrie は模擬シェルに限定し、実ホストへのプロキシと外部ファイル取得を無効にする。デコイの外向き通信は既定拒否とし、本番・管理ネットワークから隔離する。CPU・メモリ・PID・記録容量と稼働時間には上限を設ける。新規接続の誘導、公開範囲、起動・終了は Edge が承認し、AZ-06 が証跡の確定とリセットを担う。[アーキテクチャ](architecture.md) · [安全モデル](safety-model.md)

## AZ-06 の Web 限定 Lite

署名済みパッケージの縮小条件と資源・証跡予算は AZ-06 が検証する。[Lite 契約](lite-profiles.md) · [Deception #35](https://github.com/01rabbit/Azazel-Deception/issues/35)

Nexus 製品は ADR-0029 に従い Paramiko SSH と HTTP の接触を記録する。その負荷・intake の遅延評価は Nexus が担当する。AZ-06 側の OpenCanary は既定無効の任意センサー候補で、ログの来歴、重複・欠落、秘匿化の受入条件を個別に持つ。[Nexus ADR-0029](https://github.com/01rabbit/Azazel-Nexus/blob/main/docs/adr/0029-edge-directed-decoy.md) · [Deception #76](https://github.com/01rabbit/Azazel-Deception/issues/76)

## Knowledge に渡す観測

AZ-06 が観測事実を正規化し、Edge の証跡経路で非信頼入力として扱ったうえで Knowledge に渡す。以下は既存 Fabric 契約への対応づけを確認するための観測項目であり、新しいワイヤ形式の定義ではない。[連携仕様と効果評価の階層](deception-knowledge-integration.md) · [契約](contracts.md)

| 区分 | 渡す内容 |
|---|---|
| 実行条件 | パッケージ・シナリオの版、プロファイル、CPU アーキテクチャ、ランタイム、有効・省略したサービス、実行と証跡の参照 |
| 接触と反応 | 時刻、サービス、セッション参照、入口・手掛かりへの接触、認証試行と結果、操作の分類、対象の合成ファイル、切断 |
| 測定結果 | 到達段階、試行数、セッションの接続時間、最初と最後の観測操作の時間差。操作が1回ならその旨を記録する |
| 解釈に必要な条件 | 資源飽和、ログ欠落、観測打ち切り、プロファイルによる観測不能。別サービス間で同一主体と結び付ける根拠と不確実性 |

生のコマンド列や認証入力値を通常の転送対象から除外し、必要な原記録はアクセス・保持期間を制限した証跡として参照する。SSH のない Lite で「認証試行ゼロ」と集計すると結果を誤るため「観測対象外」を明示する。Knowledge は確信度と反証を伴う評価を人に返す。接続時間から攻撃者が失った総時間や囮への信頼を断定せず、設定変更には人の意図と Edge の承認を要する。

## 段階的な実装計画

以下は本提案内の作業順である。プロジェクト全体のフェーズ移行とライブ公開には既存の判定基準を適用する。[ロードマップ](roadmap.md) · [ライブ公開条件](live-gate-checklist.md)

| 段階 | 実装するもの | 次へ進むための確認 |
|---|---|---|
| 1. 契約とシナリオ | 既存の署名済み参照版を保ち、新版の構成、合成資産、観測項目と Fabric 契約の対応表を作る | 専用版と Web 限定 Lite をドライランし、必要な公開面・資源上限・省略項目が意図どおりになる |
| 2. amd64 隔離ラボ | nginx と Cowrie のイメージ、来歴、SBOM を検証し、合成クライアントで手掛かりから模擬ファイルまでたどる | 接触・認証・操作の順序が記録と一致する。隔離と資源制限を確認し、終了・再起動後には証跡を検証でき、前回の模擬状態は残らない |
| 3. 観測の受け渡し | Edge 経由の観測取り込みと Knowledge の再生評価を合成データで検証する | 同じ入力から同じ集計を再現する。重複・欠落・無操作セッションを識別し、秘密入力を含む試験値が転送されない |
| 4. Lite の予算評価 | 同じ基底パッケージから Web 限定版を生成し、単発接触と手掛かり追跡を試す | AZ-06 プロファイルの資源・証跡予算をピーク負荷時にも満たす |
| 5. 効果の比較と公開判定 | 同じ負荷・観測期間で手掛かりの有無を比較し、認証後の操作率、次段階への到達率、操作の時間差を評価する | 分母、欠測、プロファイル差を併記して解釈できる。ライブ公開は既存の実機隔離、停止・復旧、Edge 承認の各条件を満たしてから判断する |

### 段階1の検証用パッケージ

[未署名の構成例](../examples/packages/municipal-maintenance-amd64/package.yaml)では、standard に HTTP 8080 と SSH 2222、lite に HTTP 8080 を宣言した。ポートはコンテナ内部のサービス面を表す。Cowrie の OCI インデックスと amd64 イメージはダイジェスト固定で、来歴と SBOM の検証は未完了。資源上限は既存の参照予算を仮置きした。合成の保守案内、模擬ファイル、実行用 Compose の作成は段階2で行う。

再現にはリポジトリ直下で `python -m pytest -q tests/test_maintenance_amd64_plan.py` を実行する。検査は既存の Fabric 契約で構成例を検証し、既存の縮小処理で Web 限定版を生成する。署名済み参照版と公開プロファイル定義は従来のダイジェストを指す。

| 観測例 | 既存の InteractionObserver.record への対応 |
|---|---|
| 合成 URL への接触 | surface、lure_id、observed_at、evidence_refs に対象と根拠を記録する |
| 認証と後続の探索 | observation_class、reaction_kind、attempt_count に種別と件数を対応づける。セッションと合成ファイルの参照は、段階3で許可する metadata の項目を確定する |
| 滞在と欠測 | dwell_ms の測定区間を明示する。runtime_context と confounder_tags を添え、操作間隔と接続時間を区別する |

[観測エミッター](../src/azazel_deception/runtime/observation.py) · [構成検査](../tests/test_maintenance_amd64_plan.py)

### 段階2の amd64 隔離ラボ実行結果

[ラボ専用 Compose](../runtime/compose/maintenance-lab/compose.yaml) を使用し、内部ネットワークのみ・ホスト公開ポートなしで実行した。合成クライアントは Web の案内に従い、Cowrie の模擬シェルで OS 表示ファイルを読み取った。nginx の HTTP 200、同一 SSH セッションの認証成功・コマンド入力・切断、およびクライアントが受け取った内容を[観測記録](evidence/maintenance-amd64-lab/observations.json)に保存した。実行用 Compose と一時状態を破棄して再作成し、前回セッションと状態マーカーの消失、手掛かりの再取得、保管済み観測記録のハッシュ一致を[リセット記録](evidence/maintenance-amd64-lab/reset.json)に残した。

リポジトリ直下で、未使用の出力先を指定して再現できる。

```sh
python scripts/dev/maintenance_lab.py /tmp/az06-maintenance-evidence
```

合成クライアントの HTTP と SSH はラボ内部から接続し、SSH の転送には Web コンテナ内の nc を使う。この結果が示すのは Compose での動作と使い捨て状態のリセットまでである。Cowrie の来歴・SBOM、Edge が承認した経路での接続元保持、AZ-06 ライフサイクル API、Knowledge への転送は別途検証する。

### 段階3の Edge 経由 Knowledge 再生結果

[再生ドリル](../scripts/dev/maintenance_replay.py)は段階2の SHA-256 を照合し、既知の HTTP 200 と SSH 操作を Fabric の観測に射影する。Edge の KnowledgeIngestClient がローカルの実 Knowledge HTTP API に送り、ワーカーが一時 DB に格納する。固定キャプチャ内のソース別位置が再送時の安定 ID となる。利用には隣接する Azazel-Edge と Azazel-Knowledge、および Fabric と API 依存が入った Knowledge の Python 環境が必要。リポジトリ直下で同環境の Python を使い、`python scripts/dev/maintenance_replay.py` で再実行できる。

[実測結果](evidence/maintenance-amd64-lab/knowledge-replay.json)では実記録から6件を得た。合成の無操作セッション3件を加え、途中のファイル参照1件だけを保留して送信した。キャプチャ側の期待 ID と Knowledge 着地行を照合すると、無操作と配送欠落が各1セッションとなる。補送後の全件再送は純増ゼロで、保存内容と Knowledge の advisory metadata も一致した。セッション分類はラボ側の照合結果で、採取前の欠測や自動操作の有無までは示さない。

認証成功は種別のみを渡す。合成の秘密値を含むユーザー名・パスワード・鍵フィールドを入力に追加し、射影結果が不変であること、Edge の全 POST 本文と Knowledge 保存行に秘密値がないことを検査した。HTTP の認可には一時発行した Edge クライアント用トークンを使用した。

### 署名済み nginx 参照版でのランタイム統合

Cowrie ラボとは別に、既存の nginx 参照版で Web canary を任意に有効化できる。アダプターは認証済みの起動判断、パッケージのダイジェスト、配置で選ばれた HTTP 面を照合し、起動成功後にだけ私有 Unix ソケット上の canary 応答を開始する。提示物とトークンはメモリに保持する。nginx はクライアントから受け取ったヘッダーを破棄して自身のリクエスト ID を付ける。成功したマーカー要求は観測として記録し、期限後の要求には 404 を返す。終了時には記録失敗件数を証跡に残す。リセット後も既存の証跡を再生できる。

今回の amd64 Docker 試験は固定イメージと合成 HMAC 判断を用いた。以前の arm64 厳格試験は旧ファイル提示方式の証拠である。新方式の厳格な両アーキテクチャ検証、実 Edge 承認、実機の経路撤収、保護ホスト隔離は未検証。[再現手順と前提](CANARY_CONTAINER_LAB.md)
