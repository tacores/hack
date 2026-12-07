# 横方向移動（RMM）の検出

https://tryhackme.com/room/rmmtoolslateralmovementanalysis

Remote Monitoring and Management

## 基礎

エージェントレス型とエージェント型がある。前者の例は PDQ Deploy、後者の例は MeshCentral 。

## イベントログ

### エージェントレス型

| **対象** | **イベントログ** | **イベントID** | **内容・説明** |
| :--- | :--- | :--- | :--- |
| プッシュ元 | System | 7045 | サービスインストール |
| プッシュ元 | Sysmon | 1 | プロセス作成 |
| プッシュ先 | System | 7045 | サービスインストール |
| プッシュ先 | System | 7036 | サービスの状態が変更された |
| プッシュ先 | Security | 5145 | ネットワーク共有オブジェクトがチェックされた |
| プッシュ先 | Sysmon | 1 | プロセス作成 |

### エージェント型

| **対象** | **イベントログ** | **イベントID** | **内容・説明** |
| :--- | :--- | :--- | :--- |
| 送信元 | Sysmon | 1 | プロセス作成（エージェントの実行） |
| 送信元 | System | 7045 | サービスインストール |
| 送信元 | Security | 4698 | スケジュールされたタスクが作成された（オペレーターが選択したアカウントでシェルを起動するためにタスクが作成される） |
| 送信元 | Sysmon | 1 | プロセス作成（エージェントを介して実行されるコマンド） |
| 宛先 | Security | 4624 | ログオン（ログオンタイプ3：ネットワーク） |

## アーティファクト

### PDQ Deploy（ソース）

```
ProgramData\Admin Arsenal\PDQ Deploy\

Database.db: PDQの導入履歴(SQLite)
PDQDeployAuditLog.log: オペレータが作成したもの
console_summary.txt: コンソール設定
```

### MeshCentral（ソース）

```
C:\Program Files\Mesh Agent\

MeshAgent.msh: エージェントの設定ファイル


レジストリ
HKLM\SYSTEM\ControlSet001\Services\Mesh Agent　エージェントのサービス

HKLM\SOFTWARE\Open Source\Mesh Agent　エージェントの登録情報
```

## 回避と軽減

https://tryhackme.com/room/rmmtoolslateralmovementanalysis?taskNo=9&sharerId=674ed42e2374d1bc93db444c
