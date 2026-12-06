# 修正依頼: prefilter が数値・ドメイン専用ルールを起動不能にする

## 宛先

`impure0xntk/LiteLLM-Guardrail-Secret-Mask` (rev `adc6cb6c129e10daf41929bb310d157304542fee`)

## 症状

betterleaks の設定 (`betterleaks_config` 経由で渡すカスタム TOML) に、数値やドメインだけを
検出するルールを追加しても、それらは永久に発火しない。同じ設定を `betterleaks stdin` に
直接食わせると正しく検出するので、betterleaks 側の問題ではなく、このガードレールの
prefilter が原因している。

再現テキスト:

```
10.0.0.1 172.20.10.1 192.168.0.1 vpn-bot.ntkinstance.dpdns.org
```

期待: 4 件すべて `[REDACTED:...]` に置換される。
実際: 1 件も置換されない。

## 原因

`src/litellm_guardrail_secret_mask/scanner.py:252`

```python
if len(text) < self.min_secret_length or not looks_like_secret(text):
    return ()
```

`looks_like_secret` (`scanner.py:178-181`) は `_SECRET_KEYWORDS` (`scanner.py:45`) の
部分文字列判定のみ:

```python
def looks_like_secret(text: str) -> bool:
    """Cheap prefilter: True when the text could plausibly contain a secret."""
    lowered = text.lower()
    return any(keyword in lowered for keyword in _SECRET_KEYWORDS)
```

`_SECRET_KEYWORDS` は `key`, `token`, `secret`, `password`, `auth`, `akia`, `sk-` などの
みで構成され、数字・ドメイン・IP を含まない。そのため上記テキストは prefilter で
`False` になり、betterleaks プロセスが起動しない。

重要なのは、この prefilter が **設定ファイルの `keywords` を参照していない** 点。
カスタムルールに `keywords = ["ntkinstance.dpdns.org"]` と書いても prefilter には
一切影響せず、設定側からは回避不可能。

## 依頼内容

prefilter を「設定に宣言されたキーワード」も尊重する形へ変更してほしい。

### 案 A (推奨): 設定の keywords を prefilter に統合する

`SecretScanner` がロード済みの betterleaks 設定 (`config_path`) から `keywords` を
集めて `_SECRET_KEYWORDS` と和集合を作り、prefilter に渡す。これなら利用者が
カスタムルールにキーワードを書くだけで済み、設定と prefilter の二重管理が消える。

### 案 B: prefilter を撤廃する

betterleaks のキーワードパス自体が同じ判定をすでに行っているため、prefilter は
「プロセス起動コストの削減」でしかない。`min_secret_length` 判定だけ残して
`looks_like_secret` を外すだけでも症状は解消する。誤検出リスクは betterleaks 側が
担保する。

### 案 C: オプトアウト設定を追加する

`litellm_params` に `disable_prefilter = true` のような口を用意する。後方互換は
保てるが、利用者が設定の意図を 2 箇所に書く必要がある。

## 併せて依頼したいこと (betterleaks 1.10.1 の数値リテラル破棄)

prefilter を直しても、もう 1 つ独立した問題が残る。betterleaks 1.10.1 は
**マッチが数字とドットのみで構成される finding を無条件に破棄する**
(`12345` は発火し、`[IP_ADDRESS]` は不発)。RE2 のため lookaround は使えず、
`secretGroup` や文字クラスによる回避も効かない。マッチ末尾に英字を 1 つ
含める形 (`...\.[0-9]{1,3}[a-zA-Z]`) でのみ回避できる。

これは betterleaks 側の仕様なので upstream には報告済みだが、ガードレール
プロジェクト側でも以下をお願いしたい。

- 数値・ドメイン専用ルールを bundled 設定に含める場合、この制約を README に明記する。
- 可能なら `betterleaks` のバージョン判定を行い、数値 finding を破棄する
  バージョンと非破棄バージョンの差を検出して警告する。

## 検証方法

```bash
printf '%s\n' '10.0.0.1 172.20.10.1 192.168.0.1 vpn-bot.ntkinstance.dpdns.org' \
  | betterleaks stdin --no-banner --exit-code 0 -f json -r - -c custom.toml
```

- 現状: `no leaks found` (prefilter 未通過のためガードレール経由では 0 件)。
- 期待: ドメインと IP が finding として返り、`mask_text` で `[REDACTED:...]` に置換される。

テスト追加の提案:

```python
def test_prefilter_accepts_config_keywords() -> None:
    """A custom rule's keywords must reach the prefilter."""
    scanner = mock_scanner(config_path="custom.toml")  # keywords = ["ntkinstance..."]
    scanner.binary = "/nonexistent/betterleaks"  # A spawn would fail; none happens.
    assert asyncio.run(scanner.scan("vpn-bot.ntkinstance.dpdns.org")) != ()
```

## 環境

- betterleaks 1.10.1
- litellm-guardrail-secret-mask 0.1.0
- NixOS 25.05 (flakes)
