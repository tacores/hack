# 横方向移動（WMI）の検出

https://tryhackme.com/room/investigatinglateralmovementviawmi

Windows Management Instrumentation (WMI)は、Windows システムをリモートで照会および管理するための標準化されたインターフェイスであり、Microsoft による Web-Based Enterprise Management (WBEM) の実装。

## 基礎

### リモートWMI実行の仕組み

| **プロトコル** | **デフォルトポート** | **一般的な用途** |
| :--- | :--- | :--- |
| DCOM | 135（初期接続）+ 動的高位ポート（49152～65535） | `wmic.exe`、Impacketの`wmiexec.py`、および大半の攻撃者向けツールでデフォルトとして使用 |
| WinRM | 5985（HTTP）または5986（HTTPS） | PowerShell Remoting上にWMIを重ねて使用する場合に利用 |

1. クライアントはターゲットの RPC エンドポイントマッパーに TCP 135 で接続する。
2. エンドポイント マッパーは WMI サービス用に動的な高ポート (49152～65535) を返す。
3. クライアントは Kerberos (ホスト名を使用) または NTLM (IP アドレスを使用、またはデフォルトで NTLM を使用する Impacket などのツールを使用) を介して認証する。
4. クライアントは DCOM を介して WMI メソッド呼び出し (例: Win32_Process.Create()) を発行する。
5. WMI サービスは、要求を処理するために WmiPrvSE.exe (WMI プロバイダーホスト) を起動する。
6. WmiPrvSE.exe は操作を実行し、必要に応じて子プロセスを起動する。

### 重要なポイント

- 攻撃者がWMIを介して実行する全てのコマンドは、宛先ホストの `WmiPrvSE.exe` の子プロセスとして表示される。
- WMIは対話型セッションではない。各呼び出しは単一のコマンドを実行して戻り値を返すだけでシェルは存在しない。攻撃者は出力をファイルにリダイレクトして別途取得する必要がある。
- ターゲット指定がホスト名の場合はKerberos、IPアドレス指定の場合はNTLM認証になる。どちらの場合もネットワークログオン（タイプ３）になる。Impacketは、`-k` オプションを指定しない限り、ホスト名指定してもNTLM認証を使用する。

## 3つの攻撃バリエーション

### ネイティブ wmic /node:

Windows 11 24H2より前のWindowsクライアントおよびWindows Server 2022までプリインストールされていた方法。

```ps
wmic /node:THM-SQL-SRV /user:TRYHATMESTUDIOS\nathan.brooks /password:P@ssw0rd!123 process call create "cmd.exe /c whoami > C:\Windows\Temp\out.txt"
```

### Impacket wmiexec.py

PyInstallerでパッケージ化されたWindowsビルドが update.exe として保存されたとする。

```ps
update.exe TRYHATMESTUDIOS/nathan.brooks:P@ssw0rd!123@10.5.10.130 "whoami /all"

update.exe -hashes :NTLM_HASH TRYHATMESTUDIOS/nathan.brooks@10.5.10.130 "net group ""Domain Admins"" /domain"
```

下記のようなコマンドラインの形状が特徴。

```ps
cmd.exe /Q /c <command> 1> \\127.0.0.1\<share>\__<epoch> 2>&1
```

### Powershell Invoke-WmiMethod / Imvoke-CimMethod

```ps
Invoke-WmiMethod -ComputerName THM-SQL-SRV -Class Win32_Process -Name Create -ArgumentList "cmd.exe /c whoami"

Invoke-CimMethod -ComputerName THM-SQL-SRV -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine="cmd.exe /c whoami"}
```

Invoke-CimMethodは最新の代替手段であり、デフォルトでは WS-Management (WinRM) を使用する。DCOM に強制的に接続するには、

```ps
# まず DCOM セッションを作成
$s = New-CimSession -ComputerName THM-SQL-SRV -SessionOption (New-CimSessionOption -Protocol Dcom)

# 次に実行
Invoke-CimMethod -CimSession $s ...
```

### プロセスチェーン

宛先ホストのプロセスチェーンの形は３つとも同じ。

```
svchost.exe (-k DcomLaunch)
  └── WmiPrvSE.exe
        └── cmd.exe /c <attacker command>
              └── whoami.exe, ipconfig.exe, net.exe, etc.
```

## イベントログ

### 宛先ホスト

#### ログオン（Security 4624）

```
EventID = 4624 AND LogonType = 3
```

4672（特権ログオン）も発生する。

#### プロセス実行（Sysmon 1）

```
EventID = 1 AND ParentImage CONTAINS "WmiPrvSE.exe"
```

#### WMIアクティビティの検証（WMI-Activity-Operational 5857/5858）

### 送信元ホスト

#### 明示的な資格情報を使用してログオンが試行された（Security 4648）

```
EventID = 4648
```

攻撃者が暗黙的な資格情報（現在のセッショントークン）を使用した場合、4648は発生しない可能性がある。

#### プロセス実行（Security 4688）

```
EventID = 4688 AND NewProcessName ENDSWITH "wmic.exe"
```

もちろんSysmon 1 があればそれでもよい。

#### スクリプトブロック（PowerShell Operational 4104）

エンコードされたコマンドであっても完全なコマンドが記録される。

### Impacket攻撃の特徴

1. ログオンがNTLM認証であること
2. `cmd.exe /Q /c cd \ 1> \\127.0.0.1\ADMIN$\__1730928473.456789 2>&1` のコマンドの形
3. `ADMIN$` 共有アクセスイベント（Security 5145）

```
EventID = 5145 AND ShareName = "\\\\*\\ADMIN$"
```

4. 送信元実行バイナリの OriginalFileName が空白

## アーティファクト

### Prefetch, Amcache

Amcache（C:\Windows\appcompat\Programs\Amcache.hve）はバイナリのSHA1、パス、メタデータ（OriginalFileNamePEを持っている場合はそれも）を記録し、削除後も保持されるため、名前が変更されたImpacketバイナリの識別情報を復元するのに役立つ。

### MFT, Journal

その他、ConsoleHost_history.txt も確認。

## 予防と緩和

https://tryhackme.com/room/investigatinglateralmovementviawmi?taskNo=8&sharerId=674ed42e2374d1bc93db444c
