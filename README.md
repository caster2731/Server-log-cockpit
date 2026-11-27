# Server Log Cockpit
**[English]** | [日本語](#japanese)

Server Log Cockpit is a fast nginx access log analyzer with a web dashboard.
It ships as a single executable (Windows / Linux / macOS) with the UI embedded.

## ✨ Features

- **⚡ Fast**: logs are parsed once in parallel into in-memory columns. A 1 GB log (4.7M lines) loads in about 0.5 s; every filter afterwards takes milliseconds.
- **📊 Dashboard**: PV, UU, data transfer, error rate, status codes, top IPs / paths / user agents / referers.
- **📈 Timeline**: requests and errors over time (auto bucket size), or by hour of day. Click a point to zoom in.
- **🔎 Drill-down**: click any IP, path, UA, referer or status to filter the whole dashboard. Search request lines by substring.
- **📜 Log lines**: browse matching raw lines, newest first.
- **🕵️ Security**: SQLi / XSS / path traversal / command injection (incl. Shellshock) / attack tools / sensitive files / exploit probes, in the request line, referer and user agent, including URL-encoded payloads.
- **🚫 Block list**: suspicious IPs scored by attacks and 4xx scans; export selected ones as nginx `deny`, iptables, Windows Firewall or a plain list (optionally merged into /24 ranges).
- **🤖 Bot filter**: exclude crawlers and scripts.
- **🔴 Live monitor**: appended lines stream in via Server-Sent Events, and the dashboard updates incrementally.
- **🗂 Rotated logs**: globs such as `access.log*` load every match, `.gz` included.
- **🌐 English / Japanese**, light / dark theme.

## 🚀 Getting Started

Requires [Go](https://go.dev/dl/) 1.27+ to build.

```bash
go build -o logcockpit.exe ./cmd/logcockpit      # Windows
GOOS=linux GOARCH=amd64 go build -o logcockpit ./cmd/logcockpit   # Linux server
```

Run it:

```bash
logcockpit                      # opens http://127.0.0.1:8989 in your browser
logcockpit -report access.log   # print a summary in the terminal
```

Enter a log path (or use the folder button) and press **ANALYZE**.

### Running on a server

By default the dashboard only listens on `127.0.0.1`. To listen on the network you must restrict which files can be read:

```bash
logcockpit -addr 0.0.0.0:8989 -root /var/log/nginx -open=false
```

There is no authentication; put it behind a VPN, SSH tunnel or an authenticating reverse proxy.

| Flag | Default | Description |
|---|---|---|
| `-addr` | `127.0.0.1:8989` | Listen address |
| `-root` | (none) | Only allow log files under this directory. Required for non-loopback `-addr` |
| `-open` | `true` | Open the browser on start |
| `-report` | | Analyze a file / glob, print a summary and exit |

## 📝 Log format

nginx / Apache `combined` (and `common`) format. Extra trailing fields are ignored.
```
$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
```

## 🧑‍💻 Development

```bash
go test ./...
go run ./cmd/logcockpit
```

Layout: `internal/logparse` (parser), `internal/security` (signatures), `internal/store` (columnar store, queries, incremental refresh), `internal/server` (HTTP API), `web/` (embedded frontend).

---

<a name="japanese"></a>
# Server Log Cockpit (日本語)

Server Log Cockpit は、高速な nginx アクセスログ解析ツールです。UI を内蔵した単一の実行ファイル (Windows / Linux / macOS) で動きます。

## ✨ 主な機能

- **⚡ 高速**: ログは一度だけ並列に解析してメモリ上に列形式で保持します。1GB (470万行) の読み込みが約0.5秒、その後の絞り込みは数ミリ秒です。
- **📊 ダッシュボード**: PV、UU、転送量、エラー率、ステータスコード、IP / パス / UA / リファラーのランキング。
- **📈 アクセス推移**: 時系列 (粒度は自動) と時間帯別を切り替え。グラフをクリックするとその時間帯にズーム。
- **🔎 ドリルダウン**: IP・パス・UA・リファラー・ステータスをクリックすると全体がその条件で絞り込まれます。リクエストの部分一致検索も可能。
- **📜 ログ一覧**: 条件に合う生ログを新しい順に表示。
- **🕵️ セキュリティ検知**: SQLi / XSS / パストラバーサル / コマンドインジェクション (Shellshock含む) / 攻撃ツール / 機密ファイル / 脆弱性探り。リクエスト・リファラー・UAを、URLエンコードされた形も含めて検査。
- **🚫 ブロックリスト**: 攻撃や4xxスキャンからIPをスコア付けし、選んだものを nginx の `deny`・iptables・Windowsファイアウォール・IPリストで出力 (/24 にまとめることも可能)。
- **🤖 ボットフィルター**: クローラーやスクリプトを除外。
- **🔴 ライブモニター**: 追記された行を Server-Sent Events で即時表示し、統計も差分で更新。
- **🗂 ローテート済みログ**: `access.log*` のようなワイルドカードで `.gz` も含めてまとめて読み込み。
- **🌐 日本語 / 英語**、ライト / ダークテーマ。

## 🚀 使い方

ビルドには [Go](https://go.dev/dl/) 1.27 以上が必要です。

```bash
go build -o logcockpit.exe ./cmd/logcockpit      # Windows 用
GOOS=linux GOARCH=amd64 go build -o logcockpit ./cmd/logcockpit   # Linux サーバー用
```

起動:

```bash
logcockpit                      # ブラウザで http://127.0.0.1:8989 が開きます
logcockpit -report access.log   # ターミナルに集計結果を表示
```

ログのパスを入力 (またはフォルダボタンで選択) して **解析開始** を押してください。

### サーバー上で動かす場合

既定では `127.0.0.1` でしか待ち受けません。ネットワークに公開する場合は、読めるファイルを `-root` で制限する必要があります。

```bash
logcockpit -addr 0.0.0.0:8989 -root /var/log/nginx -open=false
```

認証機能はないので、VPN・SSH トンネル・認証付きリバースプロキシの内側で使ってください。

## 📝 対応ログ形式

nginx / Apache の `combined` (および `common`) 形式。末尾に追加フィールドがあっても読めます。

## 🛡️ ライセンス

MIT License
