# 横方向移動（SMB）の検出

https://tryhackme.com/room/smblateralmovementanalysis

## 基礎

### ファイル共有

```ps
net use Z: \\10.82.96.17\PAYROLL$

net use
```

 共有フォルダにアクセスすると認証がトリガーされる。通常Kerberos認証が使用されているドメインでは、ホスト名ではなくIPアドレスでホストにアクセスした場合、WindowsはNTLM認証に切り替わる。

### IPC$ を介したリモートシステム管理

- `sc \\HOST query` リモートホスト上のサービスを検査または制御する。
- `reg query \\HOST\HKLM\...` リモートレジストリ用。
- `schtasks /s HOST ...` リモートでスケジュールされたタスクを管理する。

```ps
schtasks /create /s 10.82.96.17 /tn "TestTask" /tr "cmd.exe /c whoami > C:\Windows\Temp\out.txt" /sc once /st 00:00 /ru SYSTEM

schtasks /run /s 10.82.96.17 /tn "TestTask"

wmic /node:10.82.96.17 /user:Administrator /password:iloveyou process call create "C:\Temp\payload.exe"

psexec \\10.82.96.17 -u 10.82.96.17\Administrator -p iloveyou -c -s .\Payload.exe
```

| **名前付きパイプ** | **用途** |
| :--- | :--- |
| `\pipe\svcctl` | サービスの作成と制御（PsExec、smbexecで使用） |
| `\pipe\atsvc` | スケジュールタスクの作成と実行 |
| `\pipe\winreg` | リモートレジストリの読み取り・書き込み |

| **攻撃手法** | **フォルダ** | **実行トリガー** | **覚えておくべき痕跡** |
| :--- | :--- | :--- | :--- |
| SMBファイル配置 + WMI | `C$` / `ADMIN$` | WMI（DCOM/RPC） | 共有フォルダ上にペイロードが配置され、`WmiPrvSE.exe` によって起動される |
| PsExec | `ADMIN$` | `svcctl` パイプ（`IPC$`） | `PSEXESVC.exe` を配置し、サービスを1つインストールしてSYSTEM権限で実行する |
| psexec.py | `ADMIN$` | `svcctl` パイプ（`IPC$`） | PsExecと同じパターンだが、ハッシュによる認証に対応している |
| smbexec.py | `C$` / `ADMIN$` | `svcctl` パイプ（`IPC$`） | 永続的なバイナリは残さず、一時的なサービスと共有フォルダ上のファイルを短時間に大量生成する |

## イベントログ

| **イベントID** | **ログ** | **デフォルト状態** | **記録される内容** | **CMDでの有効化方法** |
| :--- | :--- | :--- | :--- | :--- |
| 4624 / 4672 | Security | 有効 | 対象ホストへのネットワークログオン、および特権ログオン | `auditpol /set /subcategory:"Logon" /success:enable`<br>`auditpol /set /subcategory:"Special Logon" /success:enable` |
| 4688 | Security | 無効 | コマンドラインを含むプロセス作成情報 | `auditpol /set /subcategory:"Process Creation" /success:enable`<br>コマンドラインの記録には追加設定が必要：<br>`reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f` |
| 5140 / 5145 | Security | 無効 | 管理共有および名前付きパイプへのアクセス | `auditpol /set /subcategory:"File Share" /success:enable`<br>`auditpol /set /subcategory:"Detailed File Share" /success:enable` |
| 7045 / 4697 | System / Security | 有効（7045）/ 無効（4697） | サービスのインストールおよび状態変更 | 7045：追加設定不要（SCMがデフォルトで記録）<br>4697：`auditpol /set /subcategory:"Security System Extension" /success:enable` |
| Sysmon 1 / 3 / 11 / 17 / 18 | Sysmon Operational | 標準機能ではない | プロセスの親子関係、ネットワーク通信、ファイル書き込み、名前付きパイプ | Sysmonのインストールが必要 |

## アーティファクト

| **SMB調査の確認事項** | **調査対象の痕跡** | **ツール** |
| :--- | :--- | :--- |
| このアカウントはどのリモート共有に接続したか？ | `MountPoints2` | RECmd、Registry Explorer |
| 共有フォルダ間でファイルが移動されたか？また、それはいつか？ | `$UsnJrnl:$J` | MFTECmd |
| SMB経由で配置されたファイルは残存しているか、それとも削除されたか？ | `$MFT` | MFTECmd |
| `svcctl` パイプ経由で実行するために、どのサービスが作成されたか？ | `SYSTEM`ハイブのサービスキー、トランザクションログ | RECmd、`rla.exe` |

### MountPoint2

NTUSER.DAT

```
Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2
```

```ps
RECmd.exe -f "C:\Cases\NTUSER.DAT" --kn "Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2"
```

### SMBを介したファイル移動：USNジャーナル

```ps
MFTECmd.exe -f "C:\Cases\$J" -m "C:\Cases\$MFT"  --csv . --csvf usn.csv
```

### サービスキー

SYSTEM

```
HKLM\SYSTEM\CurrentControlSet\Services\<name>
```

### NetScan

NetScan でSMB検出が実行されたとき、`C:\Windows\delete.me` が作られる。（ジャーナルを調査）

## 封じ込め、予防、緩和

https://tryhackme.com/room/smblateralmovementanalysis?taskNo=7&sharerId=674ed42e2374d1bc93db444c
