# WinDbg

## テクニック

```sh
# timberlinehealthcore モジュールの関数を一覧表示
x timberlinehealthcore!*

# キーワードで絞る
x timberlinehealthcore!*debug*

# 関数を逆アセンブル
u timberlinehealthcore!IsDebugLoggingEnabled L30
```
