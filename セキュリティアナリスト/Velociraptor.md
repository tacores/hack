# Velociraptor

https://tryhackme.com/room/velociraptorhp

https://tryhackme.com/room/advancedvelociraptor

https://docs.velociraptor.app/

ユニークで高度なオープンソースのエンドポイント監視、デジタルフォレンジック、サイバー対応プラットフォーム。

## 展開

Velociraptor は、実行ファイルがサーバーまたはクライアントとして機能し、 Windows、Linux、MacOS で実行できるという点でユニーク。また、Velociraptor は、 Amazon EFS や Google Filestore などのクラウド ファイル システムとも互換性がある。

https://docs.velociraptor.app/docs/deployment/

```shell
# Start the Velociraptor Server (Ubuntu Terminal):
cd velociraptor
./velociraptor-v0.5.8-linux-amd64 --config server.config.yaml frontend -v

# Add Windows as a client (CMD)
velociraptor-v0.5.8-windows-amd64.exe --config velociraptor.config.yaml client -v
```

### Instant Velociraptor

ローカル マシンにのみ展開される、完全に機能する Velociraptor システム

https://docs.velociraptor.app/docs/deployment/#instant-velociraptor

```
Velociraptor.exe gui
```

## クライアントとのやり取り

`Show All` ボタンを押すとクライアントが表示され、操作できるようになる。

- クライアントから 24 時間通信が無い場合は、状態が赤い点になる
- シェルを実行する機能、履歴を表示する機能などがある

### 収集

https://docs.velociraptor.app/docs/artifacts/

- アーティファクト選択で `Windows.KapeFiles.Targets` などを選択
- Configure で収集したい項目を選択
- Launch を押すと実行される

### VFS（仮想ファイルシステム）

https://docs.velociraptor.app/docs/clients/vfs/

クライアントのファイルシステムと対話するためのインターフェイス

- file
- ntfs
- registry
- artifact

## VQL（ヴェロキラプトルクエリ言語）

https://docs.velociraptor.app/docs/vql/

- notebook タブからノートを作成できる。jupyter と似ている。
- タイプを MarkDown ではなく、VQL を指定することに注意。
- ノートブックの補完機能を使うには、`?` を入力。
- コマンドラインから実行することも可能。

```cmd
velociraptor.exe -v query "SELECT * FROM info()"
```

### 構文

```
SELECT <Column Selectors> FROM <VQL plugin> WHERE <filter expression>
```

VQL リファレンス  
https://docs.velociraptor.app/vql_reference/

フォレンジックのためには、適したプラグインを探すことが肝要  
https://docs.velociraptor.app/docs/forensic/

## アーティファクト交換

https://docs.velociraptor.app/exchange/

コミュニティによるアーティファクトを見ることができ、参考になる。  
公式のレビューや承認は一切受けていないので、使用する場合は展開する前に内容を完全に理解することが必須。

## 高度なVQL

https://tryhackme.com/room/advancedvelociraptor?taskNo=4

`hunt_id='H.DAH4REODRO2KI'` は、`Windows.KapeFiles.Targets` のハントIDとする。

クライアントIDとホスト名

```vql
SELECT client_id, os_info.hostname
FROM clients()
LIMIT 20
```

### フリート全体にわたるRDPセッション

```vql
SELECT EventTime, SourceIP AS Source, Hostname AS Destination, UserName
FROM foreach(
  row={SELECT ClientId, FlowId FROM hunt_flows(hunt_id='H.DAH4REODRO2KI')},
  query={
    SELECT System.TimeCreated.SystemTime AS EventTime,
           System.Computer AS Hostname,
           UserData.EventXML.User AS UserName,
           UserData.EventXML.Address AS SourceIP,
           System.EventID.Value AS EventID
    FROM parse_evtx(
      filename='/clients/' + ClientId + '/collections/' + FlowId + '/uploads/auto/C:/Windows/System32/winevt/Logs/Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx',
      accessor='fs'
    )
    WHERE EventID = 21 AND UserName =~ 'corpadmin'
  }
) ORDER BY EventTime
```

### フリート全体にわたる永続性

```vql
SELECT * FROM foreach(
  row={SELECT ClientId, FlowId FROM hunt_flows(hunt_id='H.DAH4REODRO2KI')},
  query={
    SELECT * FROM foreach(
      row={
        SELECT OSPath FROM glob(
          globs='/ControlSet001/Services/*',
          accessor='raw_reg',
          root=pathspec(
            DelegateAccessor='fs',
            DelegatePath='/clients/' + ClientId + '/collections/' + FlowId + '/uploads/auto/C:/Windows/System32/config/SYSTEM',
            Path='/'
          )
        )
        WHERE OSPath =~ 'AnyDesk|RustDesk|TeamViewer|ScreenConnect|ConnectWise|Atera|Splashtop|LogMeIn|Ammyy|RemoteUtilities|NetSupport|Kaseya|Syncro|ISLOnline'
      },
      query={
        SELECT client_info(client_id=ClientId).os_info.hostname AS Hostname,
               ImagePath,
               DisplayName
        FROM read_reg_key(
          globs=OSPath.Path,
          accessor='raw_reg',
          root=pathspec(
            DelegateAccessor='fs',
            DelegatePath='/clients/' + ClientId + '/collections/' + FlowId + '/uploads/auto/C:/Windows/System32/config/SYSTEM',
            Path='/'
          )
        )
      }
    )
  }
) ORDER BY Hostname
```

コマンドラインに /CurrentVersion/Run キーを持つコマンドを検索。

```vql
SELECT * FROM foreach(
  row={SELECT ClientId, FlowId FROM hunt_flows(hunt_id='H.DAH4REODRO2KI')},
  query={
    SELECT client_info(client_id=ClientId).os_info.hostname AS Hostname,
           timestamp(epoch=System.TimeCreated.SystemTime) AS EventTime,
           EventData.CommandLine AS CommandLine
    FROM parse_evtx(
      filename='/clients/' + ClientId + '/collections/' + FlowId + '/uploads/auto/C:/Windows/System32/winevt/Logs/Security.evtx',
      accessor='fs'
    )
    WHERE System.EventID.Value = 4688 AND CommandLine =~ 'CurrentVersion.{1,3}Run'
  }
) ORDER BY EventTime
```

### MFT

```vql
SELECT * FROM foreach(
  row={
    SELECT OSPath
    FROM glob(
      globs='/clients/<ClientId>/collections/<FlowId>/uploads/ntfs/*/$MFT',
      accessor='fs'
    )
  },
  query={
    SELECT *
    FROM parse_mft(filename=OSPath, accessor='fs')
    WHERE FullPath =~ '(?i)service\\.conf' OR Name =~ '(?i)service\\.conf'
  }
)
```

### Prefetch

```vql
LET _ <= SELECT * FROM Artifact.Windows.KapeFiles.Remapping(
  ClientId='<ClientId>',
  FlowId='<FlowId>'
)

SELECT PrefetchFileName, Hash, RunCount, LastRunTimes, Binary
FROM Artifact.Windows.Forensics.Prefetch(binaryRegex='(?i)svchost\\.exe')
```

## オフラインコレクター

https://tryhackme.com/room/advancedvelociraptor?taskNo=5&sharerId=674ed42e2374d1bc93db444c

exeをパラメータなしで実行することでビルド時に設定された方法で出力される。後でサーバー側に持っていきインポート。
