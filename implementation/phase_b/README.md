# Phase B（資源観測）隔離実装

- 位置づけ: 設計追補 v10 §9 の Phase B の隔離実装。本人の開始承認（B-4、2026-12-06）に基づく。**本番環境への配置・有効化はしていない**（systemd ユニットは定義と静的検証のみ）。本番環境（heartbeat-h1 本体、Phase A の記録、既存サービス）には触れていない（heartbeat-h1 の pulse.json と systemd 状態は読み取りのみ）。
- 実装計画: `PLAN.md`（構成・記録契約・観測範囲・未検証範囲）。
- 構成（全て決定的な Python。依存は標準ライブラリと同梱ローカルモジュール signals のみで、第三者パッケージなし。ネットワーク・モデル利用・LLM なし）:
  - `signals.py` ― §3.2.2 信号分類と §3.2.3 二軸状態の共有実装。分類の格上げ（回数による枯渇の推定）はしない。
  - `monitor.py` ― 外部監視の本番形（phaseb-monitor/1.3、記録 Schema PHASE-B-MONITOR-RECORD/1.1）。60秒契約で観測記録（monitor_log.jsonl、追記専用・ハッシュチェーン）を書く。取得可能な明示信号だけを収集し、観測契約のない資源（AI利用枠・文脈容量・金銭・本人の確認要求）は UNKNOWN のまま理由つきで記録する。追記が塞がれた記録は observed_at を保持したままキューに残り、後から追記された場合は遅延到着として識別できる（written_at − observed_at）。各観測は安定した観測ID（observation_id）を持ち、再起動時は追記済みのキュー項目を破棄して二重登録を防ぐ。復元はキューの末尾まで含め、キューファイルの読み取り・解析失敗は Fail Closed（起動拒否・終了コード3・隔離報告）とする。キュー項目は読み込み時に完全な構造検証を行い（観測IDの型・形式に加え、ID を除いたペイロードから再計算した内容ハッシュとの一致、必須フィールド、resources の構造と二軸の組の整合、hb_sequence の型・範囲、記録 Schema との整合）、内部構造が不正な項目も、内容を改変して ID を据え置いた項目も、同じ Fail Closed 経路へ入れる。heartbeat sequence は JSON 整数型のみを厳密に受理する。評価器の実行状態は NOT_IMPLEMENTED と記録する（未実装・NOT_RUN・UNKNOWN の区別は設計追補 §5.1／§1.7 どおり）。生成するファイルのモードは 0660 をプログラム自身が明示する（umask 依存にしない）。一時ファイルを介する書き込みは、0600 で生成しディスクリプタを保持したまま書き、完成後に 0660 を設定して fsync してから差し替える（書き込み中の読める窓を作らない）。PID ファイルも内容を書く前にモードを設定する。
  - `checker.py` ― 稼働確認係の本番形（phaseb-checker/1.2）。完全性ゲート（Fail Closed、A-01／A-01-2 の継承）、欠落候補（GAP_CANDIDATE）の記録、systemd 状態による停止判定（STOPPED_CONFIRMED＋GAP_OPENED）、遅延到着と未充足スロットを区別する解決・終了イベント（GAP_CANDIDATE_RESOLVED／GAP_CLOSED）。過去の記録・イベントは書き換えない。生成するファイルのモードは監視と同じく 0660 を明示し、一時ファイルの作り方も監視と同じ安全な方式に揃えた。
  - `systemd/` ― phaseb-monitor.service／phaseb-checker.service／phaseb-checker.timer の定義。本番の配置設定を明示している（コード配置先 `~/vestard-ops/primitive-circuit-monitor/`、PHASEB_RUNTIME と PHASEB_PULSE_PATH の明示、実行ユーザー／グループ root／root、UMask=0007）。`systemd-analyze verify` で静的検証済み（tests/systemd_verify_output.txt）。配置・有効化はしていない。
  - `tests/` ― test_signals.py（分類・二軸の単体試験）／run_scenario.py（60秒契約の実走シナリオ）／test_a01_phaseb.py（本番形 checker への A-01 同種試験）／test_systemd_source.py（実バスへの状態取得の読み取り専用検証）／measure_dependencies.py（依存関係の実測）／test_pulse_sequence.py（sequence 厳密検証の境界試験）／test_restart_queue.py（再起動を挟む重複排除・状態復元・キュー Fail Closed 試験）／test_unit_permissions.py（ユニット配置値と実行主体の権限試験）。
- 時刻の定義: プリフライトで確定した OPEN_GAP 方式を継承する。gap_start＝expected_next_at、detected_at は検知時刻、gap_opened_at は OPEN イベントの追記処理の開始時刻（書き込み完了時刻ではない）、gap_end は再開後の最初の正常（定時）記録の時刻。遅延到着した記録は gap_end にならない。
- 実行（隔離環境）:
  - 単体・A-01・systemd 状態源の各試験: `tests/` の各スクリプトを直接実行（数秒〜数十秒）。
  - 実走シナリオ: `python3 tests/run_scenario.py`（約7.5分。runtime/ を初期化して実行する）。
  - 依存関係の実測: `python3 tests/measure_dependencies.py`（pulse の65秒観測を含む）。
