# ADCS不正使用の検出

https://tryhackme.com/room/microsoftadcsabusedetection

Active Directory証明書サービスの悪用手法の検出。

## 基礎

### 4つの構成要素と、それぞれが保持する証拠

| **構成要素** | **ホスト** | **保持する証拠** |
| :--- | :--- | :--- |
| **エンタープライズCA** | THM-CA-SRV | 発行データベース（`.edb`）、レジストリ内のポリシー設定、CA自身の秘密鍵、要求監査が有効な場合のイベント `4886` / `4887` |
| **証明書テンプレート** | ディレクトリ（Configuration NC） | 証明書の発行ルール。テンプレートオブジェクトの属性として保存され、すべてのDCに複製される |
| **KDC / PKINIT** | THM-DC | 提示された証明書の検証記録。イベント `4768` およびシステムログのイベント `39` / `40` / `41` |
| **証明書登録クライアント** | THM-MKT-WS | ユーザーの証明書ストア内の発行済み証明書、DPAPIで保護された秘密鍵、通常の実行・ファイルシステム上の痕跡（Prefetch、Amcache、`$MFT`、`$UsnJrnl`） |

1. CA（認証局）：発行した内容と発行先は把握しているが、ログオン情報を見ることはない。
2. ドメインコントローラーはログオンを認識するが、証明書がどのようにして作成されたのかは知らされない。
3. テンプレートオブジェクト：不正な発行を可能にしたルールを保持するが、現在のルールのみを保持し、その履歴は保持しない。
4. クライアント: 物理的な証明書と鍵を保持する。

これらを結びつけるのは証明書のシリアル番号。認証局 (CA) は発行時にデータベースの行にシリアル番号を書き込む。ドメインコントローラー (DC) は証明書が提示されたときに認証イベントに同じシリアル番号を書き込む。

### クライアントの証明書ストアの場所

```
C:\Users\<user>\AppData\Roaming\Microsoft\SystemCertificates\My\Certificates\
```

ファイル名は証明書のSHA1サムプリントであり、サムプリントファイル名自体が結合キー。同じサムプリントは、CAデータベース内およびそれを参照するすべてのイベントで証明書を識別する。

### 存在の有無

| **Tier** | **記録される条件** | **例** |
| :--- | :--- | :--- |
| **0：常に存在する** | 設定に関係なくOSによって書き込まれる | `.edb`（CAの発行データベース）、`$MFT`（NTFSのファイル・ディレクトリ情報）、`$UsnJrnl`（ファイルシステムの変更履歴）、レジストリハイブ、UAL/SUM（ユーザーアクセス情報）、Amcache（アプリケーション実行情報）、ShimCache（アプリケーション互換性キャッシュ）、メモリイメージ |
| **1：デフォルトで有効** | 初期状態で有効だが、保存期間に制限があり、消去も可能 | `4768`（KerberosのTGT要求）、システムログの `39` / `40` / `41`（KDCによる証明書の検証・アカウントとのマッピングに関するイベント） |
| **2：設定に依存** | 管理者が有効化した場合にのみ記録される | `4886`（証明書要求の受信）、`4887`（証明書要求の承認・証明書の発行）、`4888`（証明書要求の拒否）、`4889`（証明書要求の保留）、`5136`（ディレクトリサービスオブジェクトの変更）、`4662`（ディレクトリサービスオブジェクトに対する操作）、`5145`（ネットワーク共有へのアクセス権限の確認）、`4688`（プロセスの作成）、`4104`（PowerShellスクリプトブロックの記録） |

### 証明書とADアカウントの対応付け

KerberosのPKINIT（証明書ベース認証）で、証明書とADアカウントの対応付けに問題があった場合のイベント。

| **イベント** | **内容** |
| :--- | :--- |
| `39` | 証明書自体は有効だが、安全にADアカウントへマッピングできないため、KDCが認証を拒否した |
| `40` | 証明書の発行時期がアカウントの作成より古い。Compatibilityモードで問題として検出される |
| `41` | 証明書内のSIDと、マッピング先アカウントのSIDが一致しない |

いずれもDCの Systemログに記録され、プロバイダーは Microsoft-Windows-Kerberos-Key-Distribution-Center（Kdcsvc）。

### 分類

| **分類** | **攻撃手法** | **概要** |
| :--- | :--- | :--- |
| 脆弱な証明書テンプレート | ESC1, 2, 3, 9, 10, 13-15 | テンプレートの設定によって、他人になりすますためのログオン証明書が発行される |
| CAの設定不備 | ESC6, ESC12, ESC16 | CA自体が安全でない設定で証明書を発行する、または安全でない動作をする |
| アクセス制御の不備 | ESC4, ESC5, ESC7 | 攻撃者が証明書テンプレート、CA、PKIオブジェクトの設定を書き換えられる |
| 署名されていないエンドポイント | ESC8, ESC11 | 被害者の認証をリレーし、攻撃者のために証明書を登録させる |

## 証明書テンプレートのアクセス制御の悪用（ESC4）

テンプレートオブジェクトへの書き込み権限を持つ誰かが、そのルールを悪用可能な形に書き換え、使用する。

```ps
# 書き込みアクセス権を列挙
Certify.exe find /vulnerable
```

### 攻撃者が変更する内容

| **属性** | **変更内容** | **影響** |
| :--- | :--- | :--- |
| `msPKI-Certificate-Name-Flag` | `ENROLLEE_SUPPLIES_SUBJECT` ビットを設定する | CAではなく、証明書の要求者が証明書のSubjectを指定できる |
| `msPKI-Enrollment-Flag` | 管理者承認ビットをクリアする | 人による承認を必要とせず、証明書が即座に発行される |
| `pKIExtendedKeyUsage` | クライアント認証用EKUが含まれていることを確認する | 発行された証明書をメール署名だけでなく、ログオンにも使用できる |
| `nTSecurityDescriptor` | 低い権限のユーザーに登録権限を付与する | 一般ユーザーがそのテンプレートを使用して証明書を要求できる |

これらを組み合わせることで、通常のテンプレートが、要求者が指定した任意のサブジェクトに対して、承認手順なしで低権限アカウントにログオン可能な証明書を渡すテンプレートへと変化する。

### 更新イベント

```ps
$p = 'C:\Artifacts\CA-Audited\THM-DC\EventLogs\Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=5136]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'SubjectUserName','ObjectDN','AttributeLDAPDisplayName','OperationType','AttributeValue' }
```

- OperationType値の `%%14674` は追加、`%%14675`は削除

### 変更履歴

属性ごとにバージョン数と最終更新時刻を保持している。

```ps
# AD レプリケーション メタデータ
repadmin /showobjmeta

Select-String 'msPKI|pKIExtendedKeyUsage|nTSecurityDescriptor' 'C:\Artifacts\CA-Dark\THM-CA-SRV\CertificateServices\current-objmeta.txt'
```

## 証明書テンプレートの悪用（ESC1）

```ps
# 証明書は有効だがKDCが認証を拒否した試み
$p = 'C:\Artifacts\CA-Audited\THM-DC\EventLogs\System.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=39]]" -Oldest |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'AccountName','Subject','Issuer','SerialNumber','Thumbprint' }
```

```ps
# 証明機関（CA）データベースの内容を表示
certutil -view

Import-Csv 'C:\Artifacts\CA-Audited\THM-CA-SRV\CertificateServices\ca-view.csv' |
  Select-Object 'Issued Request ID','Caller Name','Requester Name','Signer Application Policies','Issued Common Name'
```


```ps
# 証明書を表示
certutil -dump 'C:\Artifacts\CA-Audited\THM-CA-SRV\CertificateServices\issued-certs\RID<Issued Request ID>.cer'
```

- 4886（証明書要求の受信）イベントでも、要求者とUPNが異なる場合は注意。

## 証明書テンプレートの設定不備の悪用（ESC2, ESC3）

登録エージェントは、正当かつ有用な機能。証明書要求エージェントEKU（`1.3.6.1.4.1.311.20.2.1`）を含む証明書は、その所有者が他のユーザーに代わって証明書を要求することを可能にする。

これは、ヘルプデスクがスタッフ用のスマートカードを登録したり、モバイルデバイス管理システムがユーザーの不在時にデバイスに証明書をプロビジョニングしたりする方法。悪用された場合、これは2つのリクエストシーケンスになる。攻撃者はまず自分のアカウントに登録エージェント証明書を登録し、次にそれを使用してドメイン管理者の代理としてログオン証明書のリクエストに署名する。

```ps
Certify.exe request /template:User /onbehalfof:tryhatmestudios\adm-luke.sullivan /enrollcert:agent.pfx
```

```ps
certutil -view

Import-Csv 'C:\Artifacts\CA-Audited\THM-CA-SRV\CertificateServices\ca-view.csv' |
  Select-Object 'Issued Request ID','Caller Name','Requester Name','Signer Application Policies','Issued Common Name'
```

## CA構成の妨害（ESC16）

攻撃者が実行するコマンド。この後CAの再起動が必要。  

```ps
# 発行する証明書から特定の拡張機能（OID 1.3.6.1.4.1.311.25.2）を除外（無効化）するための設定コマンド
certutil -setreg policy\DisableExtensionList +1.3.6.1.4.1.311.25.2
```

このレジストリ値を書き込むには、 CAホスト上でローカル管理者権限またはCA管理権限が必要なので、攻撃者は実行時点で既に権限を保有してる。つまり、ESC16は侵入に利用するのではなく、侵入後のアクセス権限の維持に利用する。

管理コンソール外から変更したとき、CA構成変更イベントは発生しない。

```ps
$p = 'C:\Artifacts\CA-Audited\THM-CA-SRV\EventLogs\Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4890 or EventID=4891 or EventID=4892]]"
```

レジストリキーには最終更新日時が残っている。

```
...\Services\CertSvc\Configuration\tryhatmestudios-THM-CA-SRV-CA\PolicyModules\
    CertificateAuthority_MicrosoftDefault.Policy\DisableExtensionList
```

この攻撃を受けた後、完全強制モードでは証明書は強力マッピングチェックに失敗するようになるため、正当な認証要求の失敗が多発する可能性がある。（39イベント）

## 封じ込め

https://tryhackme.com/room/microsoftadcsabusedetection?taskNo=10&sharerId=674ed42e2374d1bc93db444c
