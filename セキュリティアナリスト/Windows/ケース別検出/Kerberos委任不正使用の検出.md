# Kerberos委任不正使用の検出

https://tryhackme.com/room/kerberosdelegationabuse

## 委任の基礎

### 1. 制約付き委任（Constrained）と RBCD

#### S4U（Service for User）とは？

通常、Kerberos認証では「ユーザーが直接そのサービスにログインする」必要がある。しかし、Webサーバーやバックエンド処理のように、「ユーザーが直接アクセスしていないのに、そのユーザーになりすまして別サーバー（DBやファイルサーバーなど）へアクセスしたい」ケースがある。

これを実現する Kerberos の拡張機能が S4U で、以下の2段階の仕組みがセットになっている。

#### S4U2Self（自分宛てチケットの取得）

サービスが KDC（ドメインコントローラーの認証基盤）に対し、「まだうち（サービス自身）に認証していないユーザーAの分として、自分宛てのチケットをください」とお願いする仕組み。

```
（ユーザーAがWeb画面のログインIDとパスワードでログインした場合のイメージ）

「ユーザーAはうちには Kerberos で認証してきていないけど、別の方法で本人確認は済んでいる。だから、ユーザーAがうちに Kerberos でログインしたのと同じ状態のチケット（自分宛てチケット）を特別に発行してくれない？」
```

これ単体では「ユーザーAが本当に認証した証拠」にはならず、あくまで次のステップで交換するためのチケットを手に入れる準備。

#### S4U2Proxy（別サービス宛てチケットへの交換）
S4U2Self で手に入れた「自分宛てチケット」を KDC に提出し、「ユーザーAとして別のサービス（例：DBサーバー）にアクセスするためのチケットに交換してください」とお願いする仕組み。

ここで KDC が「このサービスに委任が許可されているか（制約付き委任や RBCD の設定）」をチェックする。

実際に KDC（ドメインコントローラー）へリクエストが飛ぶため、DC は Event ID 4769（TGS要求のログ）を記録し、「誰が要求したか」を Transited Services というフィールドに残す。

### 2. 「非制約委任（Unconstrained Delegation）」

昔ながらの非制約委任は、S4U を使わず全く別の動きをする。

1. ユーザーが対象サービスへアクセスする際、KDC はチケットに OK-AS-DELEGATE というフラグを立てる。

2. クライアント（ユーザー側）は、自分のチケットの「転送用コピー（TGTの転送）」をリクエストの中に同梱してサービスへ渡す。

3. サービスはそのチケットをメモリ上にキャッシュ（保存）し、それを使って好きな別サーバーへアクセスできる。

この方式では、「ユーザーの代理として別サービス用チケットを KDC に取りに行く」という動きが発生しない。そのため、DC 側で記録するものがなく、ログの Transited Services フィールドは空（- や空白）のままになる。

### 3. ログの Transited Services は「検知」ではなく「分岐点（Fork）」

- Transited Services に値が入っている → S4U2Proxy が使われた（＝制約付き委任 または RBCD）
- Transited Services が空（-） → S4U2Proxy は使われていない（＝非制約委任など、別の経路）

| **Type**              | **Configured on** | **Controlling attribute**                  | **What it bounds**                  |
| :-------------------- | :---------------- | :----------------------------------------- | :---------------------------------- |
| Unconstrained         | 委任元ホスト      | `TRUSTED_FOR_DELEGATION`                   | 制限なし。任意のプリンシパル、任意のサービス |
| Constrained           | 委任元プリンシパル | `msDS-AllowedToDelegateTo`                 | 固定された SPN のリスト             |
| Resource-Based (RBCD) | 委任先リソース    | `msDS-AllowedToActOnBehalfOfOtherIdentity` | そのリソースのみに制限される         |

### 4769（TGSチケット要求）

```ps
Get-WinEvent -Path 'C:\Users\Administrator\Desktop\Artifacts\Cases\Baseline\Baseline-THM-DC\uploads\ntfs\_col_Security.evtx' `
  -FilterXPath "*[System[EventID=4769] and EventData[Data[@Name='TransmittedServices']!='-']]" `
  -MaxEvents 1 |
  ForEach-Object {
    $props = [ordered]@{ TimeCreated = $_.TimeCreated; EventID = $_.Id }
    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $props[$_.Name] = $_.'#text' }
    [PSCustomObject]$props
  } | Format-List *
```

#### TicketOptions の値

| **Value** | **Where it appears** | **What it means** |
| :--- | :--- | :--- |
| `0x40810000` | 通常のサービスチケット | 通常の TGS リクエスト。S4U が関与しない場合のデフォルト値 |
| `0x40830000` | S4U2Proxy | 通常の S4U リクエスト。通常の値との違いは、制約付き委任を示す `0x20000` ビットのみ。後からサービス名が置き換えられたかどうかにかかわらず、同じ値になる |
| `0x60810010` | ベースラインを経由した転送 TGT リクエスト | Forwarded ビットを含む |

#### Transited Services の値

値が入っている場合、S4U が実行され、制約付きまたは RBCD のいずれか。

## 非制約委任

`TRUSTED_FOR_DELEGATION` が付与されたホストは、認証を行ったすべてのプリンシパルのチケットのコピーを受け取り、それをキャッシュして後でそのプリンシパルになりすますことができる。リストも、スコープも、ターゲットもない。これが制約のない状態を意味し、このようなホストを侵害するということは、そのホストに認証を行ったすべての人になりすますことを意味する。

1. Webサーバーに「非制約委任」が設定されているとする。「非制約委任」が設定されている場合、ログインしてきた相手の TGT をメモリに保存する性質がある。
2. 攻撃者は、普通に待っていても DC が Webサーバーにログインしてこないため、Printer Bug（spoolss）等を使って DC を無理やり Webサーバーへ接続させる。（強制攻撃）
3. その結果、Webサーバーのメモリ上に DC のマシンアカウントの TGT チケットがキャッシュされる。
4. 攻撃者はそのチケットをメモリから抜き取り（Mimikatz / Rubeus など）、DCSync 攻撃 などを実行してドメイン全体の管理者権限を完全に掌握できる。

### 強制攻撃の発見

ホストがチケットのコピーを受け取るには、プリンシパルがまずそのホストに対して認証を行う必要がある。ここで強制攻撃が発生する。

```ps
# 5145: 名前付きパイプへのアクセス記録
# 5145はデフォルトで監査無効になっている。5140がフォールバック。
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case1-Unconstrained\Case1-Unconstrained-THM-DC\uploads\ntfs\Security.evtx'
Get-WinEvent -Path $p `
  -FilterXPath "*[System[EventID=5145] and EventData[Data[@Name='IpAddress']='10.10.90.1']]" |
  ForEach-Object {
    $props = [ordered]@{ TimeCreated = $_.TimeCreated; EventID = $_.Id }
    ([xml]$_.ToXml()).Event.EventData.Data | ForEach-Object { $props[$_.Name] = $_.'#text' }
    [PSCustomObject]$props
  } | Format-List *
```

### 委任ホスト上のログインイベント

ドメインコントローラーが実際に認証を強制された場合、相手側にログオンイベントが記録される。

```ps
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case1-Unconstrained\Case1-Unconstrained-THM-WEB-SRV-evtx\uploads\ntfs\Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='3']]" |
  ForEach-Object {
    $d = ([xml]$_.ToXml()).Event.EventData.Data
    [PSCustomObject]@{
      TimeCreated        = $_.TimeCreated
      TargetUserName     = ($d | Where-Object Name -eq 'TargetUserName').'#text'
      IpAddress          = ($d | Where-Object Name -eq 'IpAddress').'#text'
      ImpersonationLevel = ($d | Where-Object Name -eq 'ImpersonationLevel').'#text'
    }
  } | Format-Table -AutoSize
```
- TargetUserName が DCマシンアカウント。
- `ImpersonationLevel = %%1840（委任）` は、サーバーがトークンを他の場所で再利用できることを意味する。

### 5136: 構成変更イベント

委任フラグがいつ設定されたかを調査する。デフォルトでは監査無効になっている。

```ps
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Baseline\Baseline-THM-DC\uploads\ntfs\_col_Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=5136]]" 
```

## 制約付き委任

アカウントは、`msDS-AllowedToDelegateTo`属性にリストされているSPNにのみ委任できる。このリストを編集するには、管理者のみが持つSeEnableDelegationPrivilege権限が必要。

リストにはSPNが含まれているが、返されるチケット内のサービス名は暗号的に保護されていない。`MSSQLSvc/THM-SQL-SRV`のチケットを持つ攻撃者は、それを`cifs/THM-SQL-SRV`に書き換え、ターゲットホストはそれを受け入れる。SPNリストではSQLサービスのみが許可されるとされているが、**実際にはそのホスト上のすべてのサービスが許可されている。**

### 構成変更の履歴

```ps
# 4738: ユーザーアカウントが変更された
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case2-Constrained\Case2-Constrained-THM-DC\uploads\ntfs\_col_Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4738]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'TargetUserName','SubjectUserName','AllowedToDelegateTo' } | Format-List
```

### S4U の実行

```ps
# 4769: TGS要求
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case2-Constrained\Case2-Constrained-THM-DC\uploads\ntfs\_col_Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4769] and EventData[Data[@Name='TransmittedServices']!='-']]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'TargetUserName','ServiceName','TransmittedServices','TicketOptions' }
```

ServiceNameは、SPNが解決されるコンピューターアカウント。このレコードが証明できるのはそれだけで、サービス置換はドメインコントローラーがチケットを発行した後に行われるため、誰がどのサービスを偽装したかは特定できない。

### なりすましの発見

```ps
# 4624: logon
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case2-Constrained\Case2-Constrained-THM-SQL-SRV\uploads\ntfs\_col_Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='3']]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'TargetUserName','ImpersonationLevel','IpAddress' }
```

- `ImpersonationLevel = %%1833`、Impersonation。Delegationではない。
- S4U の場合、4769(TGS要求)はサービスのセッションに属し、4624(logon)は偽装されたユーザー用に新しく作成されたログオンであるため、2 つのログオン GUID は異なる。

### サービス置換

SQLサービスへのアクセス権限を持つはずのアカウントがファイルアクセスした、等。

```ps
# 5145: ネットワークオブジェクトへのアクセス許可
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case2-Constrained\Case2-Constrained-THM-SQL-SRV\uploads\ntfs\_col_Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=5145]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'SubjectUserName','IpAddress','ShareName','RelativeTargetName' }
```

## RBCD委任（リソースベース）

アクセス許可をターゲットホストに移動しました。コンピューターオブジェクトは、`msDS-AllowedToActOnBehalfOfOtherIdentity` に、そのオブジェクトになりすますことができるユーザーをリストする。

### コンピュータアカウント作成

```ps
# 4741: コンピュータアカウント作成
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case3-RBCD\Case3-RBCD-THM-DC\uploads\ntfs\Security.evtx'
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4741]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'TargetUserName','SubjectUserName' }
```

```ps
# 5136: ディレクトリサービスオブジェクトの変更
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=5136]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data |
    Where-Object Name -in 'SubjectUserName','ObjectDN','AttributeLDAPDisplayName','AttributeValue','OperationType' }
```

`msDS-AllowedToActOnBehalfOfOtherIdentity` が変更されたことは分かるが誰が権限を得たかは分からない。4742で確認。

```ps
# 4742: コンピュータアカウントが変更された。
Get-WinEvent -Path $p -FilterXPath "*[System[EventID=4742]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data }
```

これも基本的に変更箇所がハイフン表示になるため、設定した内容は分からない。ただし誰が変更を行ったかはわかる。

```ps
# 7045: 新しいサービスがインストールされた
$p = 'C:\Users\Administrator\Desktop\Artifacts\Cases\Case3-RBCD\Case3-RBCD-THM-SHR-SRV-evtx\uploads\ntfs\System.evtx'
Get-WinEvent -Path $p `
  -FilterXPath "*[System[EventID=7045]]" |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data }
```

## 3つの見分け方

### 1. チケットリクエストの Transited Services が入力されているか？

ハイフンの場合は非誓約委任。

### 2. いずれかのアカウントの委任リストに、実際にアクセスされたホスト上のSPNが指定されているか？

Yesの場合、制約付き委任。委任リストにSPNが含まれるだけでは不十分で実際にアクセスされたかどうかが問題。

### 3. ターゲットに対して新しく作成されたマシンアカウントと空の4742（コンピュータアカウント変更）が存在するか？

Yesの場合、RBCD。属性書き込み監査を行わない場合、書き込み自体は見えず、相関関係のみが残る。

| **Question**                                      | **Unconstrained**                                                      | **Constrained**        | **RBCD**                        |
| :------------------------------------------------ | :--------------------------------------------------------------------- | :--------------------- | :------------------------------ |
| `Transited Services` populated?                   | 記録されない                                                           | 記録される             | 記録される                      |
| `ImpersonationLevel` on the target logon          | `%%1840` Delegation（委任）                                             | `%%1833` Impersonation（偽装） | `%%1833` Impersonation（偽装） |
| Non-DC host carrying the delegation flag?         | **はい（これが識別の決め手）**                                         | いいえ                 | いいえ                          |
| Which event carries the config change by default? | 4742 - `userAccountControl` に `Trusted For Delegation` の有効化が記録される | 4738                   | 空の 4742                       |
| New computer account involved?                    | いいえ                                                                 | いいえ                 | 通常は関与する                  |
| Who could have configured it?                     | 管理者                                                                 | 管理者                 | 対象リソースへの書き込み権限を持つユーザーなら誰でも |

| **Shared evidence**              | **Could also be**        | **How we separate them** |
| :------------------------------- | :----------------------- | :----------------------- |
| 1つのアカウントに対する 4769 の大量発生 | Kerberoasting            | Kerberoasting では、後続のログオンを伴わず、多数の異なる SPN に対してチケットを要求する。委任では、1つのアカウントが多数のユーザーに対して使用され、それぞれに対応する 4624 が存在する |
| 4662                             | レプリケーション権限の悪用 | レプリケーションでは、ドメインルートに対して `1131f6aa-...` が使用される。委任では、コンピューターオブジェクトに対して `3f78c3e5-...` が使用される |
| ホスト上にチケットが集積している | 盗まれたチケットの再利用 | チケットの窃取では、そのアカウントが一度もログオンしていない場所で使用される。非制約付き委任では、チケットを受け取るように構成されたホストにチケットが集積する |
| 4741 / 4742                      | DCShadow                 | なりすましでは既存オブジェクトに SPN を追加する。RBCD では新しいアカウントを作成し、別のコンピューターの属性を編集する |

## 封じ込め、根絶、強化

https://tryhackme.com/room/kerberosdelegationabuse?taskNo=7&sharerId=674ed42e2374d1bc93db444c
