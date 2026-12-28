# BiosStitch v0.2

BIOSチップに書き込むバイナリを、**元のダンプ**と**公式ファイル**から合成するGUIツール。
手作業でやっていた「展開 → 区画比較 → 残す/置き換える → 合成 → ハッシュ → 検査」を自動化する。

## ダンプのみ診断

公式ファイルが無くても、ダンプ単体で「どこが壊れて見えるか」を解析できる。
GUIの「ダンプのみ診断」ボタン、またはCLIで公式ファイルを省略する。

```fish
python bios_builder.py dump.bin
python diagnostics.py dump.bin --json dump.diagnosis.json
```

見るのは構造的な破損で、重大度（致命／重大／注意／情報）と根拠、次の一手を出す。

- サイズがチップ容量として不自然／全FF・全00／前半後半の完全一致（読み取り失敗の型）
- Flash Descriptorの署名、regionの重なり・範囲外・region外データ
- regionごとのFF率・00率・エントロピー、消去済みregion
- MEの `$FPT` パーティション表と範囲外エントリ、`$MN2` の有無
- GbEのMACアドレス・ミラー・NVMチェックサム（0xBABA）
- BIOS region内のFV（ヘッダチェックサム、FFSファイル構造、状態バイト）、
  NVRAM満杯、FVカバー率
- リセットベクタ（末尾16バイト）とFITテーブルの有無
- 個体情報の検出（マスク表示）とベンダ／日付文字列

限界も明記する。ダンプ単体では機種・版数の一致、Boot Guard署名、
MEの構成状態、パスワードやBitLocker/PTTの状態は判定できない。
「構造上は正常に見える」は起動保証ではない。

## 合成（ダンプ＋公式ファイル）

1. **読み込み**: ダンプ（.bin）と公式ファイル（.rcv / .exe / 展開済み .bin）を選ぶ
2. **展開**: BIOSUtilities（`main.py` のパス指定）で公式コンテナを展開し、
   展開物から BIOS region 候補をスコアリングして自動選択する
3. **自動判定**: 公式ファイルが何なのかを、根拠付きで判定する
   - フルSPIイメージ（Flash Descriptorあり＋ダンプと同サイズ）
   - BIOS regionのみ／ME regionのみ（regionサイズと一致）
   - 部分／差分スライス（4KiBブロック照合で配置位置を証明できた場合のみ）
   - トリム済みBIOS regionの可能性（配置を証明できないので合成しない）
   - コンテナ（展開が必要）／不明（合成を拒否する）
4. **比較表**: 区画ごとに位置・サイズ・差分割合・FF率・推奨を表示。
   BIOS region内のFVも子行として表示する
5. **選択**: 区画ごとに「残す／置き換える」をチェックで切り替える
6. **個体情報の自動保護**（既定で有効、外すときは警告）:
   - Descriptor / ME・CSME / GbE / PDR / EC region（既定で保持）
   - GbE内のMACアドレス、ACPI MSDMテーブル（Windowsキー、チェックサム検証付き）
   - SMBIOSアンカー、Windowsキー候補文字列、Service Tag / Serial等のラベル近傍文字列
   - 公式側がプレースホルダ（`To Be Filled By O.E.M.` 等）でダンプ側に実データがある箇所
   - 個体情報を含むFV（NVRAM等）はFVごと保持し、チェックサムを壊さない
   - キーやシリアルの実値は画面・ログ・レポートに出さない（マスク表示）
7. **出力**: 合成ファイル（サイズは常にダンプと同一）＋ `.sha256` ＋ `.report.json`。
   UEFIExtractがあれば `report` モードで検査し、結果をレポートに残す。
   入力ファイルへの上書きは禁止

## 安全側の判断

- 配置を証明できないファイルは**合成しない**。推測で終端合わせ等はしない
- ブロック照合はダンプ内で一意なブロックだけが投票する（FF埋めや繰り返し
  パターンで配置を偽装できない）
- 出力はダンプを土台にするので、公式に無い区画は自動で元のまま残る

## まだできないこと（v0.1の境界）

- MEのクリーン化（未構成MEへの差し替え・FIT相当の処理）
- Boot Guard署名の検証、AMD PSP構成、2チップ構成の結合
- 圧縮FV内部のDMI/キーの直接検出（平文で見える範囲＋FVごと保持で対処）
- BIOSUtilities / UEFIExtract 本体の同梱（パス指定で外部ツールを使う）

## 使い方（Arch / fish）

```fish
cd ~/workspace/bios-chip-builder
python -m venv .venv
source .venv/bin/activate.fish
pip install PySide6
python gui.py
```

CLIでも解析・合成できる:

```fish
python bios_builder.py dump.bin official_bios.bin
python bios_builder.py dump.bin official_bios.bin -o repaired.bin
```

## テスト

実ダンプ不要の合成イメージで検証している（IFD解析、BIOS region判定、
フルイメージ、差分スライスのブロック照合、保護復元、不明ファイルの拒否、
ダンプ単体診断の正常系と破損系）。

```fish
pip install pytest
python -m pytest tests/ -q
```

## 注意

- 元ダンプは必ず2回読んで一致確認し、別に保管すること。このツールは
  ダンプを上書きしないが、書き込み先チップの容量・電圧確認は別途必要
- 保護候補には誤検出があり得る。表の確度と備考を見て、外すかどうか決める

## ライセンス

MIT License。
