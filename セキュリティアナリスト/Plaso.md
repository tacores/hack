# Plaso

https://tryhackme.com/room/plasotimelineanalysis

スーパータイムラインとは、Plasoがシステムから抽出できるタイムスタンプ付きのすべてのイベントを、単一のフォーマットに正規化し、時系列順に並べたもの。  
スーパータイムラインは、1台または2台のホストを使用する手法であり、インシデント発生中に1000ものエンドポイントをトリアージするのには適していない。

## ツールセット

| **ツール** | **機能** | **処理段階** |
| :--- | :--- | :--- |
| **log2timeline** | 解析対象のソースからイベントを抽出し、`.plaso` ストレージファイルに保存する | 抽出 |
| **pinfo** | ストレージファイルに何が含まれているか、どのように収集されたかを表示する | 確認 |
| **psort** | イベントをフィルタリング・並べ替えし、読みやすい形式で出力する | 出力 |
| **psteal** | より少ないオプションで、抽出から出力までを一度に実行する | 抽出・出力の両方 |
| **image_export** | イメージファイルからファイルを取り出す。解析（パース）は行わない | どちらでもない |

### log2timeline

```sh
# 生のディスクイメージからストレージファイルを作成する
log2timeline.py --storage-file timeline.plaso path/to/evidence.raw
```

- evtxファイルaなどを含めた多様なソース形式を同じ形で指定できる。
- トリアージ収集には数分、フルディスクイメージの作成には数時間かかる場合がある。

| **引数** | **機能** | **使用する場面** |
| :--- | :--- | :--- |
| **`--info`** | インストール環境で利用可能なプリセット、パーサー、プラグイン、ハッシュ計算機能、出力モジュールなどの情報をすべて表示する | 初めて使用するマシンで、最初に実行する |
| **`--parsers`** | 解析対象を決定する | 初回の確認以外のすべての実行で使用する。 |
| **`-z, --timezone`** | タイムゾーン情報を持たないアーティファクトに適用する優先タイムゾーンを設定する。タイムゾーンを特定できない場合はUTCを使用する | トリアージ収集データなど、完全なディスクイメージではなく、前処理によってホストのタイムゾーンを特定できないソースに使用する |
| **`--vss_stores`** | 処理対象のボリュームシャドウコピーを選択する。`1,3`のような個別指定、`1..3`のような範囲指定、`all`（すべて）、`none`（なし）を指定できる | ライブボリューム上で目的の証拠が削除または上書きされたと考える根拠がある場合に使用する |
| **`--hashers`** | ファイルの解析時にハッシュ値を計算する。`md5`、`sha256`、`all`を指定できる | 既知のハッシュセットとファイルを照合する場合に使用する。処理コストがかかる点に注意 |
| **`--status_view`** | 実行中の表示形式を制御する。`window`、`linear`、`file`、`none`を指定できる | ターミナル画面を監視するのではなく、出力をログに記録する場合は`linear`を指定する |
| **`--workers`** | ワーカープロセス数を指定する。デフォルトはCPU数から1を引いた数 | 他の作業にも使用しているマシンでは、ワーカー数を減らす |

### pinfo

ストレージファイルを読み込み、そのファイルに関する情報を提供する。ファイルの内容は一切変更しない。

```sh
pinfo.py -v /mnt/c/Users/Administrator/Desktop/timeline.plaso

pinfo.py -v ./timeline.plaso | grep -A45 "Events generated per parser"
```

| **引数** | **機能** | **使用する場面** |
| :--- | :--- | :--- |
| **`-v, --verbose`** | デフォルトのサマリーに、パーサーごとのイベント件数を追加する | ほぼ常に使用する。イベント件数が特に有用な情報であるため |
| **`--sections`** | 指定したセクションに出力を限定する。`--sections list`で利用可能なセクションを確認できる | 出力全体が長く、特定の部分だけを確認したい場合 |
| **`--compare`** | 現在のストレージファイルと別のストレージファイルとの差分を比較する | パーサーの選択を変更したことで、実際に解析結果が変化したかを確認する場合 |
| **`--output_format`** | 出力形式をテキスト、JSON、Markdownのいずれかに指定する | イベント件数を直接読むのではなく、別のツールや処理に渡す場合 |

### psort

ストレージファイルを読み込み、フィルタリング、ソートを行い、指定された形式で出力

```sh
psort.py -o l2tcsv -w /mnt/c/cases/T3-timeline.csv /mnt/c/Users/Administrator/Desktop/timeline.plaso
```

| **引数** | **機能** | **使用する場面** |
| :--- | :--- | :--- |
| **`-o, --output_format`** | 出力モジュールを選択する。`-o list`ですべてのモジュールを確認できる | 毎回の実行で指定する。このRoomでは`l2tcsv`形式を使用する |
| **`-w, --write`** | ターミナルではなくファイルに出力する | 出力が数行を超える場合は毎回使用する |
| **`FILTER`** | 位置引数。ストレージファイルの後に指定し、一致するイベントだけを抽出する | 調査対象について何らかの情報が分かっている場合に使用する。詳細はTask 5を参照 |
| **`--slice`** | 指定した1つのタイムスタンプを中心に、前後のイベントを取得する。デフォルトは前後5分。タイムゾーンオフセット付きのISO 8601形式で指定する | 既知のイベントが1つあり、その前後に何が起きていたかを確認したい場合 |
| **`--slice_size`** | `--slice`の対象範囲を分単位で変更する | 前後5分では範囲が狭すぎる場合や、ノイズが多すぎる場合 |
| **`--slicer`** | フィルターに一致するイベントに加え、それぞれの一致イベントの前後のイベントも取得する | フィルターで目的のイベントは見つかるが、それぞれの前後の状況も確認したい場合 |
| **`-a, --include_all`** | デフォルトで有効な重複排除を無効にする | `psort`が確認したい行を重複としてまとめてしまった可能性がある場合 |
| **`--output_time_zone`** | `l2tcsv`および`dynamic`出力モジュールで、出力するタイムスタンプのタイムゾーンを設定する | 現地時間での表示を期待する読み手にタイムラインを提示する場合 |
| **`--analysis`** | イベントに対して解析プラグインを実行する。代表的なものにタグ付けがある | 手作業でイベントを確認するのではなく、ルールに基づいてイベントにラベルを付ける場合 |

-o list でサポートされているすべての出力モジュールを表示する。以下、知っておくべきもの。

| **出力モジュール** | **出力内容** | **使用する場面** |
| :--- | :--- | :--- |
| **`l2tcsv`** | MACB列を含む17個の固定フィールドを持つCSV。元々のlog2timelineで使用されていた形式 | タイムラインを手作業で確認する際のデフォルトの選択肢。このRoomでも一貫して使用する |
| **`dynamic`** | `--fields`で列を自由に選択できるCSV | より少ない列で出力したい場合や、`l2tcsv`に含まれていないフィールドを出力したい場合 |
| **`json_line`** | すべての属性を保持した、1行につき1つのJSONオブジェクト | タイムラインを直接読むのではなく、スクリプトや別のツールに渡す場合 |
| **`tln`、`l2ttln`** | パイプ区切りのタイムライン形式。フィールド数はそれぞれ5個、7個 | TLN形式を前提とするツールと併用する場合 |
| **`opensearch_ts`** | ファイルではなくTimesketchのインデックスにイベントを書き込む | スプレッドシートを使った個人での解析から、同じタイムラインをチームで調査する環境に移行する場合 |
| **`null`** | 何も出力しない | 出力自体は不要で、タグ付けなどの解析プラグインによる処理結果だけを得たい場合 |

### psteal

一つのコマンドで抽出から出力までやる。小さなソースを素早く確認するのに適している。

```sh
psteal.py --source evidence.raw -w timeline.csv
```

### image_export

イベントではなく、イメージからファイルを抽出する。

```sh
image_export.py -w ./exported -x "docx,xlsx,pdf" evidence.raw
```

## Parser, Plugin, Preset

### Parser

パーサーは1つのフォーマットのみを処理する。prefetchパーサーは.pfファイルを読み込み、winevtxは.evtxファイルを読み込み、lnkはショートカットを読み込む。log2timelineにフォルダを指定すると、検出された各ファイルに適したパーサーが判断され、ファイルが渡される。

パーサーの全種類  
https://github.com/log2timeline/plaso/tree/main/plaso/parsers

### Plugin

アーティファクトの中には、1つのファイルの中に様々な情報が含まれているものがある。この場合、パーサーはコンテナを処理し、プラグインはその内部の処理を担当する。winregは、内部にプラグインを持つコンテナである。

### Preset

プリセットとは、特定のシステム向けに選択されたパーサーとプラグインの名前付きバンドル。  
win7, linux, macos, webhist など。

### コマンドライン

Parser, Plugin, Preset は、全て --parsers 引数で選択できる。

```sh
# Preset
log2timeline.py --parsers win7 --storage-file /mnt/c/cases/T4-preset.plaso /mnt/c/cases/kape_out

# Preset, Parser
log2timeline.py --parsers 'win7,text/syslog' --storage-file /mnt/c/cases/T4-preset-parser.plaso /mnt/c/cases/kape_out

# Parser を Preset から除外
log2timeline.py --parsers 'win7,!filestat' --storage-file /mnt/c/cases/T4-preset-minus-parser.plaso /mnt/c/cases/kape_out
```

```sh
# Prefetchのみ
log2timeline.py --parsers prefetch --storage-file /mnt/c/cases/pf.plaso /mnt/c/cases/kape_out/C/Windows/prefetch

psort.py -o l2tcsv -w /mnt/c/cases/pf.csv /mnt/c/cases/pf.plaso
```

```sh
log2timeline.py --parsers 'win7,!filestat' --storage-file /mnt/c/cases/pf-trimmed.plaso /mnt/c/cases/kape_out/C/Windows/prefetch
```

## 抽出範囲の設定

### フォレンジックアーティファクトフィルター

```sh
log2timeline.py --artifact-filters WindowsXMLEventLogSystem --storage-file /mnt/c/cases/evtx-system.plaso /mnt/c/cases/kape_out/C
```

プロジェクト  
https://artifacts.readthedocs.io/en/latest/

200個以上のうちの12個

| **定義名** | **収集する情報** |
| :--- | :--- |
| **WindowsXMLEventLogSecurity** | Securityイベントログ。ログオンやアカウント変更の記録 |
| **WindowsXMLEventLogTerminalServices** | Terminal Servicesログ。リモートデスクトップセッションの記録 |
| **WindowsPrefetchFiles** | Prefetch。実行されたプログラムとその実行時刻の記録 |
| **WindowsAMCacheHveFile** | Amcache。ファイルのメタデータを含む、プログラム実行に関する別の記録 |
| **WindowsSystemRegistryFiles** | システムレジストリハイブ（SYSTEM、SOFTWARE、SAM、SECURITY） |
| **WindowsUserRegistryFiles** | すべてのユーザーのNTUSER.DATおよびUsrClass.dat |
| **WindowsOpenSavePidlMRU** | Windowsのファイルを開く／保存ダイアログで選択されたファイル |
| **WindowsUserRecentFiles** | Recentフォルダーと、その中にあるショートカット |
| **WindowsUserJumpLists** | Jump Lists。各アプリケーションで開かれたファイルの記録 |
| **WindowsRecycleBinMetadata** | 削除されたファイルと削除元を示すメタデータファイル |
| **WindowsSystemResourceUsageMonitorDatabaseFile** | SRUM。アプリケーションごとのネットワーク使用状況の記録 |
| **WindowsScheduledTasks** | スケジュールされたタスクの定義と実行履歴 |

### YAMLファイルフィルター

```sh
log2timeline.py --file-filter /mnt/c/cases/windows.yaml --storage-file /mnt/c/cases/T5-yaml-filter.plaso /mnt/c/cases/kape_out/C
```

### タイムゾーン

```sh
log2timeline.py -z 'Europe/London' --storage-file /mnt/c/cases/T5-timezone.plaso /mnt/c/cases/kape_out
```

### イベントフィルター

Psortは、ストレージファイルの後にイベントフィルタを最後の引数として受け取る。

```sh
psort.py -o l2tcsv -w /mnt/c/cases/registry.csv /mnt/c/Users/Administrator/Desktop/timeline.plaso "data_type is 'windows:registry:key_value'"
```

```sh
# ウインドウを絞り込む
psort.py -o l2tcsv -w /mnt/c/cases/bounded.csv /mnt/c/Users/Administrator/Desktop/timeline.plaso "date > DATETIME('2026-09-15T00:00:00') and date < DATETIME('2026-09-23T00:00:00')"
```

--slice

```sh
# 特定のタイムスタンプが重要で、その前後5分間のデータを確認したい場合
psort.py -o l2tcsv -w /mnt/c/cases/slice.csv --slice "2026-09-21T14:12:00+00:00" /mnt/c/Users/Administrator/Desktop/timeline.plaso
```

--slicer

```sh
# イベントフィルターを受け取り、一致するすべてのイベントと、それぞれのイベントの前後5つのイベントを返す。
psort.py -o l2tcsv -w /mnt/c/cases/context.csv --slicer /mnt/c/Users/Administrator/Desktop/timeline.plaso "filename contains 'update.exe'"
```

### 重複

```sh
# 重複削除の無効化
psort.py -a -o l2tcsv -w /mnt/c/cases/everything.csv /mnt/c/Users/Administrator/Desktop/timeline.plaso
```

## スーパータイムラインの構築

MFTECmd を使っている理由は、処理が速いから。  
上書きではなくマージする形になるため、３つ目のコマンドにより、１つ目のコマンドで出力した my-timeline.plaso の内容が壊れるということはない。

```sh
log2timeline.py --parsers 'win7,!filestat,esedb/srum' --timezone UTC --storage-file /mnt/c/Users/Administrator/Desktop/my-timeline.plaso /mnt/c/cases/kape_out

MFTECmd.exe -f "C:\cases\kape_out\C\$MFT" --body C:\cases\T6-bodyfile --bodyf mft.body --bdl C

log2timeline.py --parsers bodyfile --storage-file /mnt/c/Users/Administrator/Desktop/my-timeline.plaso /mnt/c/cases/T6-bodyfile/mft.body

pinfo.py -v /mnt/c/Users/Administrator/Desktop/my-timeline.plaso

psort.py -o l2tcsv -w /mnt/c/cases/T6-timeline.csv /mnt/c/Users/Administrator/Desktop/my-timeline.plaso

psort.py -o l2tcsv -w /mnt/c/Users/Administrator/Desktop/new-timeline-bounded.csv /mnt/c/Users/Administrator/Desktop/my-timeline.plaso "date > DATETIME('2026-09-15T00:00:00') and date < DATETIME('2026-09-23T00:00:00')"
```
