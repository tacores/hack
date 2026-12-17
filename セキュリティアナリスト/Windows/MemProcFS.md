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
