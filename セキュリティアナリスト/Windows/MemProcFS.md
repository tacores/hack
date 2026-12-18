# MemProcFS

https://tryhackme.com/room/memprocfs-overview

https://tryhackme.com/room/processobjectsanalysis

https://github.com/ufrisk/MemProcFS

## 基礎

### 特徴

- Linux, Mac でも動作するが、解析できるのはWindowsメモリのみ。
- ライブメモリも解析できる。

### 起動方法

```ps
MemProcFS.exe -device BAY-WS-01-Snapshot9.vmem -license-accept-elastic-license-2-0 -forensic 1 -mount A
```

- device: 入力イメージを指定するために使用されます（-device pmemライブメモリ解析用）
- license-accept-elastic-license-2-0: 組み込みのYARAルールを有効にするために使用します（オプション）
- forensic-yara-rules: または、独自のYARAルールファイルを読み込むこともできます（オプション）。
- forensic: フォレンジックモード（自動分析）を有効にするかどうかを制御します。
- mountRAM: ダンプを仮想ファイルシステムとしてマウントするために使用されます。

処理が終わると、結果がAドライブにマッピングされる。

## マッピング

### タイムライン

```
/forensic/timeline
```

### ユーザー

```
/sys/users/users.txt
```

### 実行中プロセス

```
/sys/proc
```

### プロセス詳細情報

```sh
/pid/<pid>/

# 読み書き可能な匿名メモリ領域や、不自然なDLLのパスに注意
/pid/<pid>/memmap/vad.txt

# より詳細なメモリページ権限
/pid/<pid>/memmap/pte.txt

# DLLによりエクスポートまたはインポートされた関数
/pid/<pid>/modules/
```

```sh
# ハンドル
/pid/<pid>/handles/handles.txt
```

### ファイル

ファイルが保存されている可能性がある。

```sh
# 一覧
/forensic/ntfs/ntfs_files.txt

/forensic/ntfs/1/Users/...

/forensic/files/
```

### ネットワーク活動

```
/sys/net
```

- netstat.txt：アクティブなネットワークセッションと閉じられたネットワークセッションを表示します。
- netstat-v.txt：netstat.txtと同じですが、より詳細な情報が表示されます。
- /dns/dns.txt : システムがアクセスしたすべてのドメインを表示します。

### Prefetch

```
/forensic/prefetch/
```

## 不審なプロセス

### 潜在的に悪意のあるプロセス

```
/forensic/findevil/findevil.txt
```

- YR_TROJAN（YARAベースの検出） 
- PE_NOLINK（リンクされていないモジュール/DLL） 
- PROC_PARENT（既知のプロセスに疑わしい親プロセスが存在する） 
- PROC_BASEADDR（PEBと_EPROCESSの間でイメージベースアドレスが一致しない）

### YARA ルールに一致した特定の文字列

```
/forensic/findevil/yara.txt
```

## プロセスオブジェクト

### メモリデータ

メモ帳に入力していた保存前のデータなどを想定。調査するメモリアドレスをメモ。

```ps
pid\5804\heaps\0\allocations-v.txt
```

内容を保持するファイルを探し、内容表示

```ps
Get-ChildItem -Path "B:\pid\5804\heaps\0\0x0" -Recurse -Filter "*1b2206991e0*"

Get-Content -Path "B:\pid\5804\heaps\0\0x0\0x01b2206991e0.mem"
```

### レジストリ

プロセスが開いているレジストリハンドル

```
\forensic\csv\handles.csv
```

### 名前付きパイプ

名前付きパイプの名前で、マルウェアの種類を特定できる場合もある。

https://tryhackme.com/room/processobjectsanalysis?taskNo=5&sharerId=674ed42e2374d1bc93db444c

```ps
# Type は File, Device は NamedPipe になる。
/forensics/csv/handles.txt
```

### 実行制御

マルウェアは実行制御するために Mutex、セマフォ、イベントを使いがち。handles.txt に出る。

## DLLインジェクションとプロセスホローイングの検出

https://tryhackme.com/room/dllinjectionsandhollowinganalysis

### 調査ポイント

#### name/[proc-name]/memmap/vad.txt

通常、実行可能メモリ領域はWindowsローダーによってディスクからロードされたDLLまたは実行可能ファイルに対応する。  
実行可能領域にファイルによる裏付けがない場合、非常に疑わしい。

#### ディスクとメモリの不一致

メモリ内のイメージをディスク上の元の実行可能ファイルと比較する。

#### PEBモジュールリストにない非表示モジュール

メモリマッピングを直接調べ、メモリ内に存在するものの公式のPEBモジュールリストには記載されていないモジュールを特定することで、これらの隠されたモジュールを検出する。

#### 不審なメモリアクセス権限パターン

通常、WとXは排他になる。

- RWX（読み取り・書き込み・実行）
- RW → RX 遷移

### 古典的なDLLインジェクション

https://tryhackme.com/room/dllinjectionsandhollowinganalysis?taskNo=3&sharerId=674ed42e2374d1bc93db444c

DLLは最終的にLoadLibraryを介してロードされるため、通常のWindowsのロードプロセスに従う。その結果、モジュールはPEBに登録され、dlllistに表示され、ディスク上にバックアップファイルが作成される。

- 通常とは異なる場所（例：C:\Users\Public\、C:\Temp\、またはユーザーのAppDataディレクトリ）からロードされたDLL。
- 注入されたDLLのメモリ範囲内に開始アドレスが含まれる、ターゲットプロセス内のスレッド。
- 署名されていない、または疑わしい、欠落している、もしくは矛盾したバージョン情報を含むDLL。

### プロセスホローイング

https://tryhackme.com/room/dllinjectionsandhollowinganalysis?taskNo=4&sharerId=674ed42e2374d1bc93db444c

今日では、プロセスホローイングという用語は、 正当なプロセスを作成し、その実行フローを置き換えたりリダイレクトしたりして、攻撃者が制御するコードがそのプロセスの身元で実行されるようにする、より広義の手法を指すことが多くなっている。（元のイメージを NtUnmapViewOfSection() により解除するかどうかに関わらず、ということ）

- `name\[proc-name]\modules\[dll-name].dll\versioninfo.txt` の各属性が空であることは、正規のシステムコンポーネントではないことを強く示唆する。

### 反射型DLLインジェクション

https://tryhackme.com/room/dllinjectionsandhollowinganalysis?taskNo=5&sharerId=674ed42e2374d1bc93db444c

反射型DLLインジェクションは、Windowsローダーをプロセスから完全に排除する。代わりに、DLL自体にリフレクティブローダーが含まれており、インポートの解決、再配置の適用、実行可能メモリの準備など、通常LoadLibraryが処理するタスクを手動で実行する。LoadLibrary、LoadLibraryEx、または同等のローダーAPIは必要ない。

1. 疑わしいプロセスの vad.txt から、疑わしい実行可能領域を特定。
2. 該当するメモリページの `name\[ps-name]\vmemd\` をバイナリエディタで開く。
