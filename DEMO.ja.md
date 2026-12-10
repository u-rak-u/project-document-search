# 5分で見る：社内資料検索

必要なものは Python 3.10 以上です。デモは架空データのみ、PC内で実行します。

```powershell
python app.py --db demo.db --seed-demo
```

同じPCのブラウザーで http://127.0.0.1:8000 を開きます。デモアカウントは README の一覧を参照してください。役割の違いを見るときはログアウトして切り替えます。

| 操作 | 期待する結果 |
|---|---|
| viewer で資料タイトル「基本設計書」を検索 | 現行版 v02 を見つけられる。旧版・未参加案件は見えない。 |
| manager で同じタイトルを検索し「旧版のみ」を選択 | 担当案件の v01 をダウンロードできる。 |
| uploader で v02 の詳細から PDF を新版として追加 | 同じ資料IDで v03 になる。タイトル・作成者は変わらない。 |
| 現行版を取り下げる | viewer の検索から消える。前の版は現行版に戻らない。 |
| manager で「案件の操作履歴」を開く | 資料の登録・版の追加・取り下げの実行者が確認できる。 |
| admin で利用者一覧から viewer を停止 | 別ウィンドウなどで viewer がログイン中でも、次の検索やダウンロードが拒否される。 |

## 復元まで実演する

サーバー起動中でも、別のターミナルに以下を入力します。既存ファイルを上書きしません。

```powershell
python app.py --db demo.db --backup-to demo-snapshot.db
python app.py --db demo-restored.db --restore-from demo-snapshot.db
python app.py --db demo-restored.db --port 8001
```

http://127.0.0.1:8001 で復元先を確認します。再ログインして、manager から履歴・旧版が見えること、停止や案件の権限が復元時点の設定どおりであることを確認します。PC内の実演専用で、外部公開する設定ではありません。
