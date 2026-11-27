# Secret Mask Guardrail for LiteLLM — 設計書

gitleaks を検出エンジンとして使い、LiteLLM Proxy を通過する LLM トラフィックから
秘密情報 (API キー / トークン / 秘密鍵 / 接続文字列) を除去する custom guardrail の設計。

- リポジトリ名 (予定): `litellm-guardrail-secret-mask`
- パッケージ名: `litellm_guardrail_secret_mask`
- Guardrail クラス: `SecretMaskGuardrail`
- 対象 LiteLLM: `>=1.105` (hook 契約を 1.105.1 で検証済みの既存実装に合わせる)
- 検出エンジン: gitleaks `>=8.30` (手元 8.30.1 で実測)

---

## 1. 背景と動機

### 1.1 なぜ LiteLLM 層なのか

harness の `PreToolUse` hook (agent-guard / secret-guard 方式) は
「エージェントがファイルを読む前」を守る。しかし LiteLLM を経由する経路では
次が hook の外に出る:

| 経路 | PreToolUse hook で防げるか |
|---|---|
| `Read` ツールによるファイル読み取り | 防げる |
| `Bash` の `cat .env` | 防げる (コマンドパターン一致時) |
| ユーザーが直接プロンプトに貼り付けたキー | **防げない** (UserPromptSubmit は block のみ) |
| MCP サーバーが返したツール結果 | **防げない** (hook の外) |
| モデルが生成した応答に含まれる漏洩 | **防げない** (post_call 相当が無い) |
| サブエージェント / swarm 経由の间接読み取り | 部分的 |

LiteLLM は全てのプロバイダ呼び出しの**一点**に位置する。ここに置けば
クライアント (jcode / Codex / 任意の OpenAI 互換クライアント) の種別に依存せず、
上表の「防げない」経路のうち外向き (プロンプト) と内向き (応答) を網羅できる。

### 1.2 LiteLLM 組み込み `hide-secrets` は使えない

`litellm/types/guardrails.py` に `SupportedGuardrailIntegrations.HIDE_SECRETS = "hide-secrets"`
が定義されているが、`guardrail_initializers.py` の `initialize_hide_secrets()` は:

```python
try:
    from litellm_enterprise.enterprise_callbacks.secret_detection import (
        _ENTERPRISE_SecretDetection,
    )
except ImportError:
    raise Exception("Trying to use Secret Detection" + CommonProxyErrors.missing_enterprise_package.value)
```

すなわち **Enterprise 版専用**。検出器は
`enterprise/litellm_enterprise/enterprise_callbacks/secrets_plugins/` に
ベンダー別 (adafruit / adobe / airtable / algolia / atlassian / coinbase …) に並び、
`LitellmParams.detect_secrets_config` で調整する設計。OSS 版では import できない。

自作 guardrail で gitleaks を呼ぶのが OSS での現実解。

### 1.3 雛形

`impure0xntk/LiteLLM-Guardrail-Codex-MCP` の構成をそのまま踏襲する。
同リポジトリは nixos-reactor の
`submodules/nix-pkgs/pkgs/tree/litellm-guardrail-codex-mcp/default.nix` から
既に取り込まれており、ビルド・配線経路が実証済み。

---

## 2. 脅威モデル

### 2.1 守るもの

LLM プロバイダ (OpenRouter / Anthropic / OpenAI / GitHub Copilot 他) へ送信される
リクエスト本文、およびそこから返るレスポンス本文。

### 2.2 守らないもの (明示的にスコープ外)

- 既にディスク上の `~/.claude` / `~/.jcode` トランスクリプトに書かれた秘密
  (→ `slhck/scrub-claude-sessions` / `selan-ai/whatileaked` の領域)
- git 履歴に commit 済みの秘密 (→ pre-commit hook / CI の領域)
- クライアント端末上での表示 (エージェント harness 自身の transcript)
- LiteLLM の DB / ログに書き込まれるメタデータ
  (→ `logging_only` の扱いは §7.3 で別途定める)

### 2.3 前提

gitleaks は「検出漏れがあり得る」スキャナである。本 guardrail は
**defense-in-depth の一層**であり、唯一の防壁として設計しない。
agent-guard の README が明言する通り「vault / DLP / EDR / credential rotator ではない」。

---

## 3. 検出エンジン: gitleaks の呼び出し契約

### 3.1 コマンド

```bash
gitleaks detect \
  --no-git \
  --no-banner \
  --log-level fatal \
  --exit-code 0 \
  --report-format json \
  --report-path <tmpfile.json> \
  --config <gitleaks.toml> \
  -s <tmpfile.txt>
```

各フラグの根拠 (手元 8.30.1 で実測):

| フラグ | 理由 |
|---|---|
| `--no-git` | スキャン対象は git 履歴ではなくツール呼び出しの本文。repo 外でも動作する |
| `--exit-code 0` | 検出時の終了コード 1 を「エラー」と誤判定させない。判定はレポート JSON で行う |
| `--no-banner --log-level fatal` | stderr を完全に黙らせる。`-v` だけでは `INF scanned ~42 bytes` が残る (実測) |
| `--report-format json` | 機械可読。置換元文字列を `.Secret` から取る |
| `-s <file>` | gitleaks は stdin を直接取れない。一時ファイル経由が必須 |

`--redact` は**使わない**。付けると `.Secret` / `.Match` が `REDACTED` に潰れ、
置換に必要な生文字列が取得できなくなる (実測で確認)。

### 3.2 レポート JSON の形

検出あり:

```json
[{
  "RuleID": "generic-api-key",
  "Description": "Detected a Generic API Key, ...",
  "StartLine": 201, "EndLine": 201,
  "StartColumn": 9, "EndColumn": 71,
  "Match": "OPENAI_API_KEY = \"sk-proj-XPrOtQ98B4Zu5vIEeUQGJxYsWb7TAC61GwXd\"",
  "Secret": "sk-proj-XPrOtQ98B4Zu5vIEeUQGJxYsWb7TAC61GwXd",
  "File": "sample.txt",
  "Entropy": 5.186704,
  "Fingerprint": "sample.txt:generic-api-key:201"
}]
```

検出なし: `[]` (バイト列 3 バイト。**空配列であり null でもオブジェクトでもない**)

利用するフィールド:

- `.Secret` — 置換元。空文字列の finding が混入するので必ず除外する
- `.RuleID` — 監査ログ / 設定の `on_sensitive_data` 判定に使う
- `.Fingerprint` — キャッシュキー。secret 値を含まない

**使わない**: `.Match`, `.StartLine`, `.StartColumn`, `.EndColumn`, `.File`, `.Commit`。
`-s` に一時ファイルを渡すため `File` は常に一時ファイル名であり無意味。
位置情報も部分文字列置換しかしない本設計では不要。

### 3.3 実測レイテンシ (手元: i7-14700F, gitleaks 8.30.1)

| 入力サイズ | 所要時間 |
|---|---|
| 22 KB (検出 1 件) | 34〜36 ms |
| 1 MB (検出 0 件) | 133〜134 ms |

**プロセス起動 + 設定読み込みの固定コストが支配的**。hook ごとに毎回 spawn すると
リクエスト直列あたり 35 ms 以上を消費する。§6 の最適化が必須条件。

---

## 4. LiteLLM 統合ポイント

### 4.1 利用可能な hook

`litellm/types/guardrails.py`:

```python
class GuardrailEventHooks(str, Enum):
    pre_call = "pre_call"
    post_call = "post_call"
    during_call = "during_call"
    logging_only = "logging_only"
    pre_mcp_call = "pre_mcp_call"
    during_mcp_call = "during_mcp_call"
    post_mcp_call = "post_mcp_call"
    realtime_input_transcription = "realtime_input_transcription"
```

本 guardrail が実装するもの:

| hook | 用途 |
|---|---|
| `async_pre_call_hook` | 外向き。プロンプト `/ tool` 定義 / `function_call` 引数をマスク |
| `async_post_call_success_hook` | 内向き。非ストリーミング応答をマスク |
| `async_post_call_streaming_iterator_hook` | 内向き。SSE チャンクをマスク |

`pre_mcp_call` / `post_mcp_call` は MCP ツール呼び出し自体を守る。
v1 では実装せず §10 の拡張に置く。

### 4.2 基底クラスの契約

`litellm.integrations.custom_guardrail.CustomGuardrail` を継承。
`__init__` の主要引数:

```python
guardrail_name: str | None = None
supported_event_hooks: list[GuardrailEventHooks] | None = None
event_hook: GuardrailEventHooks | list[GuardrailEventHooks] | Mode | None = None
default_on: bool = False
mask_request_content: bool = False
mask_response_content: bool = False
on_violation: str | None = None
on_sensitive_data: str | None = None          # "block" (default) | "route"
sensitive_data_route_to_model: str | None = None
run_in_parallel: bool = False
only_scan_new_messages: bool = False
timeout: float | None = None
```

**`default_on=True` が必須**。Codex MCP guardrail の実装コメントに明記されている通り、
`False` だと `should_run_guardrail()` が `False` を返し hook が一度も呼ばれない。

`only_scan_new_messages` は**併用不可**:
`filter_new_texts_for_session()` が

```python
if self.mask_request_content or self.mask_response_content:
    verbose_logger.warning(
        "Guardrail %s: only_scan_new_messages not supported with masking; scanning full context.",
        self.guardrail_name,
    )
    return None
```

で full scan にフォールバックする。本 guardrail は常に mask を行うため
このオプションは設定しても無効。設計上 `False` 固定とする。

### 4.3 ブロックとマスクの使い分け

`custom_guardrail.py` が定義する例外:

```python
GuardrailRaisedException   # 汎用。400 でリクエストを落とす
BlockedPiiEntityError      # PII 検出
ModifyResponseException    # passthrough モード違反
```

本 guardrail の既定動作は **mask (置換して通す)** であり、例外を投げない。
`on_sensitive_data = "block"` を選んだ場合のみ `GuardrailRaisedException` を送出。

---

## 5. コンポーネント構成

Codex MCP guardrail と同一のファイル分割にする。

```
litellm-guardrail-secret-mask/
├── flake.nix
├── pyproject.toml
├── README.md
├── LICENSE
├── nix/
│   └── package.nix
├── src/litellm_guardrail_secret_mask/
│   ├── __init__.py          # PEP 562 lazy export
│   ├── config.py            # Pydantic config model
│   ├── guardrail.py         # SecretMaskGuardrail + initialize_guardrail
│   ├── scanner.py           # gitleaks 呼び出し + レポート解析
│   ├── masking.py           # 置換アルゴリズム
│   ├── allowlist.py         # 誤検知除外
│   └── audit.py             # 監査ログ出力
├── config/
│   └── gitleaks.toml
├── examples/
│   └── config.example.yaml
└── tests/
    ├── conftest.py
    ├── test_scanner.py
    ├── test_masking.py
    ├── test_allowlist.py
    ├── test_pre_call.py
    ├── test_post_call.py
    ├── test_streaming.py
    └── fixtures/
        └── mock-gitleaks    # gitleaks を差し替えるテスト用スタブ
```

### 5.1 `scanner.py` — gitleaks 呼び出し

責務:

- 一時ファイルへテキストを書く (`tempfile.NamedTemporaryFile`)
- `asyncio.create_subprocess_exec` で gitleaks を起動
  (hook は async なので `subprocess.run` はイベントループを止める。**禁止**)
- レポート JSON を読み `.Secret` / `.RuleID` / `.Fingerprint` を抽出
- タイムアウト / バイナリ不在 / 不正 JSON を `ScanError` に正規化

固定コスト削減のため **gitleaks は 1 リクエストあたり 1 回だけ**起動する
(§6.2 の連結スキャン)。

```python
@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    secret: str
    fingerprint: str
```

空文字列の `secret` は生成時に除去する。gitleaks は空マッチを返すことがあり、
そのまま置換に回すとテキスト全体が破壊される。

### 5.2 `masking.py` — 置換アルゴリズム

agent-guard の `tests/redaction-plan.sh` が検証している不変条件を踏襲:

1. **長い secret から順に置換する**
   `["abcd", "abcd-long"]` を短い順に適用すると `abcd-long` が
   `[REDACTED]-long` に壊れ、残る `abcd-long` が検出漏れになる。
   `.Secret` を `len` 降順ソートしてから `str.replace` を回す。
2. **正規表現を使わない**
   secret には `$`, `{`, `\`, `|` などが平気で入る。`re.escape` を挟むより
   部分文字列置換 (`str.replace`) の方が安全で速い。
3. **空 secret を捨てる**
   `while` での無限置換 / 全文字挿入を防ぐ。

置換トークンは 2 種:

| モード | トークン | 用途 |
|---|---|---|
| `irreversible` | `[REDACTED:generic-api-key]` | 既定。ルール ID で種別を示す |
| `reversible` | `<SECRET_1>` | 同一 secret を同一トークンに畳む。§7.2 で復元 |

`reversible` は Presidio の `pii_tokens` に相当する (`_finalize_presidio_anonymize_numbered_tokens`)。
Presidio 実装を参考に:

- マッピングは `request_data["metadata"]["secret_tokens"]` に**リクエスト単位**で保持する。
  グローバル辞書は並行リクエストで衝突するため禁止
  (Codex MCP guardrail の requirement 7 と同じ理由)
- 番号は既存トークン数と検出数の**大きい方 + 1** から払い出す
  (`spare_numbers = count(max(len(pii_tokens), len(runs)) + 1)`)
- 同じ番号が別の値で既に使われていたら予備番号を採る

### 5.3 `allowlist.py` — 誤検知除外

gitleaks 標準の `[[allowlists]]` を `config/gitleaks.toml` に書き、
加えて Python 側で次を弾く:

- 長さ 4 未満の secret (ほぼ確実に誤検知)
- 全て同一文字 (`0000000`, `xxxxxxx`)
- `changeme` / `your-...` / `${VAR}` / `<password>` 等のプレースホルダ

agent-guard の `gitleaks.toml` が実装している allowlist は**アンカー付き**である点が重要。
`(?i)^[a-z0-9]*example[_-]?(token|key|secret|password)[a-z0-9]*$` のように
secret **全体**が プレースホルダ形のときだけ除外する。部分文字列で除外すると
本物のトークンがすり抜ける。

### 5.4 `config.py` — 設定モデル

```python
class SecretMaskGuardrailConfigModel(GuardrailConfigModel):
    enabled: bool = True
    scan_scope: Literal["input", "output", "both"] = "both"
    token_mode: Literal["irreversible", "reversible"] = "irreversible"
    on_detection: Literal["mask", "block"] = "mask"
    deny_rule_ids: list[str] = []          # この rule は mask せず block
    target_models: list[str] | None = None
    gitleaks_binary: str = "gitleaks"
    gitleaks_config: str | None = None     # None ならパッケージ同梱を使う
    gitleaks_timeout_seconds: float = 5.0
    scan_timeout_behavior: Literal["open", "closed"] = "closed"
    max_scan_bytes: int = 262144           # 256 KB 超は切り詰め
    cache_findings: bool = True
    logging: bool = False
    audit_log_path: str | None = None
```

`scan_timeout_behavior` の既定は **closed** にする。理由は §8.2。

### 5.5 `guardrail.py` — hook 実装

#### `async_pre_call_hook`

署名は既存実装に合わせる:

```python
async def async_pre_call_hook(
    self,
    user_api_key_dict: Any,
    cache: Any,
    data: dict,
    call_type: Any = None,
) -> None:
```

走査対象:

- `data["messages"][*]["content"]`
  - `str` の他、`list` (OpenAI の content parts) も来る。
    `part["type"] == "text"` の `part["text"]` だけを対象にする
    (`"image_url"` を文字列置換すると base64 が壊れる)
- `data["tools"][*]["function"]["parameters"]` v2 以降 (§10)
- `data["messages"][*]["tool_calls"][*]["function"]["arguments"]` v2 以降

Codex MCP guardrail が実証した通り、**`data` を in-place で書き換えれば
上流リクエスト本文に反映される** (`ProxyLogging.pre_call_hook` →
`_process_guardrail_callback` が dict を rebind し、`/v1/responses` が同じ dict を使い続ける)。

マスク結果のトークンマッピングは `data["metadata"]["secret_tokens"]` に格納。
`async_post_call_streaming_iterator_hook` が同じ `request_data["metadata"]` から読む。

#### `async_post_call_success_hook`

`response.choices[*].message.content` を走査。
`tool_calls[*].function.arguments` も v2 で対象にする。

#### `async_post_call_streaming_iterator_hook`

```python
async def async_post_call_streaming_iterator_hook(
    self,
    user_api_key_dict: UserAPIKeyAuth,
    response: AsyncIterable[object],
    request_data: dict,
) -> AsyncGenerator[object, None]:
```

Presidio 実装 (`_coalesce_first_sse_frame` / `_flush_unmaskable_buffer`) が示す困難:
**境界を跨ぐ secret はチャンク単位では検出できない**。`sk-proj-` が前チャンク、
残りが次チャンクに割れると両方すり抜ける。

v1 の対処:

- デルタをバッファに蓄積し、**SSE の `data: ` フレーム境界まで**遅延させる
- バッファが `max_scan_bytes` を超えたら、**バッファ全体をマスク済みで flush せず block**
  (途中で切れた secret をそのまま流すより安全)
- `bytes` チャンク (Anthropic native SSE) は復号不能なので passthrough するが、
  ログに残す

Presidio の `_flush_unmaskable_buffer` は「復元不能ならマスクなしで流す」を選ぶが、
本 guardrail は **fail-closed を選ぶ**。秘密は「見逃す」より「遅い/失敗する」方がマシ。

---

## 6. 性能設計

### 6.1 レイテンシ目標

§3.3 の実測から、素朴な実装は 1 リクエストあたり +35 ms 以上。目標:

| 条件 | 追加レイテンシ |
|---|---|
| キャッシュヒット (同一 fingerprint) | < 1 ms |
| 短期間の再スキャン | < 5 ms |
| コールド (gitleaks 実行) | < 60 ms |

### 6.2 最適化

1. **1 リクエスト 1 spawn**
   messages を改行で連結した 1 本のテキストを作り gitleaks に 1 回だけ渡す。
   message 数に比例して spawn しない。位置情報は使わないため連結で問題ない。
2. **fingerprint キャッシュ**
   `CustomGuardrail` が持つ `DualCache` (`litellm.caching.DualCache`) に
   fingerprint → Finding を載せる。secret 値をキャッシュに入れない
   (fingerprint は値を含まないため安全)。
3. **全体ハッシュで negative cache**
   連結テキストの SHA-256 をキーに「検出なし」を覚える。
   同一プロンプトの再送 (リトライ / ストリーム再開) でスキャンを丸ごとスキップ。
4. **早期リターン**
   長さが `len(min_secret_length)` 未満、または秘密キーワード
   (`key` / `token` / `secret` / `password` / `AKIA` / `sk-` / `ghp_` …) を
   一切含まないテキストは gitleaks を起動しない。
   gitleaks 自身の `keywords` プリフィルタと同じ考え方を Python 側で先に通す。
5. **非同期 spawn**
   `asyncio.create_subprocess_exec`。`subprocess.run` はイベントループを
   ブロックするため全面禁止。
6. **サイズ上限**
   `max_scan_bytes` (既定 256 KB) で連結テキストを切り詰める。
   1 MB で 134 ms かかる実測値から、256 KB なら概ね 35〜50 ms に収まる。

### 6.3 ストリーミング

初回フレームの coalesce は最大 64 KB まで (Presidio の
`_MAX_FIRST_SSE_FRAME_BYTES` に合わせる)。

---

## 7. 運用上の判断

### 7.1 置換は「静的」にするか「可逆」にするか

| | irreversible | reversible |
|---|---|---|
| トークン | `[REDACTED:generic-api-key]` | `<SECRET_1>` |
| モデルが種別を知る | できる | できない |
| 書き戻し時の復元 | 不可 | 可 |
| 実装コスト | 低 | 中 (per-request マップ) |
| 漏洩リスク | 低い | マップが壊れると漏洩 |

既定は `irreversible`。エージェント用途では「どの種類の秘密が含まれていたか」が
分かれば十分で、値の復元は不要。`reversible` は
Cloakroom / secretgate がやっている「agent が書いたファイルに実値を戻す」を
やりたい場合のみ。v1 では実装するが既定 off。

### 7.2 復元の危険性

`reversible` モードは **Presidio の `pii_tokens` と同じ危険**を抱える。
マッピングが `request_data["metadata"]` に乗るため、
メタデータがログ・DB・コールバックに流れた時点で平文が復元可能な状態で保存される。
`audit.py` は `metadata` から `secret_tokens` を**必ず除外**してからログに書く。

### 7.3 `logging_only` モード

`CustomGuardrail.accepts_logging_only_mode()` は
`apply_guardrail` を override している場合のみ True。本 guardrail は
`apply_guardrail` を使わず hook を直接実装するので `logging_only` は使えない。
監査だけ欲しい場合は `on_detection = "mask"` + `audit_log_path` で代替する。

### 7.4 監査ログ

1 行 JSON。agent-guard の `SECRET_GUARD_FINDINGS_JSON` と同様、
**secret 値・Match を絶対に含めない**:

```json
{"ts":"2026-10-28T14:20:26Z","session_id":"...","request_id":"...",
 "direction":"input","rule_id":"generic-api-key","fingerprint":"...",
 "count":1,"action":"mask","elapsed_ms":34}
```

---

## 8. 失敗時の挙動

### 8.1 fail-open と fail-closed の定義

secret-guard の `core/scan.sh` がコメントで厳密に定義している区別を踏襲:

- **fail-open してよい**: gitleaks が「走らなかった」ため
  秘密の有無が**不明**な場合
- **fail-closed すべき**: gitleaks が走って**検出した**のに置換に失敗した場合。
  ここで open にすると guardrail の存在意義が消える

### 8.2 既定値

| 状況 | 既定動作 | 設定キー |
|---|---|---|
| gitleaks バイナリ不在 | **block** (起動時に warn) | - |
| タイムアウト | **block** | `scan_timeout_behavior = "closed"` |
| レポート JSON が壊れている | **block** | 同上 |
| 置換後のテキストに secret が残っている | **block** | 同上 |
| 検出 0 件 | そのまま通す | - |

agent-guard は Claude Code / Codex プラグインの既定を open にしているが、
LiteLLM はクライアントを選ばない一点であるため closed を既定にする。
open にすると「gitleaks が消えた」ことに誰も気づかない。

起動時に gitleaks の存在と `--version` を確認し、失敗したら
guardrail 初期化自体を例外にする (Presidio が `PRESIDIO_ANALYZER_API_BASE`
不在時に `raise Exception` するのと同じ)。

### 8.3 置換後の再検証

mask を適用したテキストをもう一度 gitleaks に通し、finding が 0 になることを確認する。
コストは 2 倍だが、§8.1 の「置換漏れで fail-open」を防ぐ唯一の確実な手段。
`verify_after_mask: bool = True` で既定 on、性能優先時のみ off にできるようにする。

---

## 9. 設定例

```yaml
model_list:
  - model_name: codex-openrouter
    litellm_params:
      model: openrouter/anthropic/claude-sonnet-4.5
      api_key: os.environ/OPENROUTER_API_KEY

guardrails:
  - guardrail_name: secret-mask
    litellm_params:
      guardrail: litellm_guardrail_secret_mask.SecretMaskGuardrail
      mode: [pre_call, post_call]
      default_on: true            # 必須。これが無いと hook が呼ばれない
      scan_scope: both            # input | output | both
      on_detection: mask          # mask | block
      token_mode: irreversible    # irreversible | reversible
      deny_rule_ids:
        - private-key             # 秘密鍵は mask せず即 block
      gitleaks_binary: gitleaks
      gitleaks_timeout_seconds: 5.0
      scan_timeout_behavior: closed
      max_scan_bytes: 262144
      cache_findings: true
      logging: false
      audit_log_path: /var/log/litellm/secret-mask.jsonl

general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
```

`mode: [pre_call, post_call]` は両方必要。`post_call` が無いと
ストリーミング hook も有効にならない (Presidio の `__init__` が
`output_parse_pii` 時に `event_hook` を post_call まで拡張するのと同じ理由)。

---

## 10. 実装順序

| 段階 | 内容 | 完了条件 |
|---|---|---|
| v0.1 | `scanner.py` + `masking.py` + テスト | 22 KB / 1 MB の実測値が再現できる |
| v0.2 | `async_pre_call_hook` のみ。irreversible | プロンプト内の `sk-proj-...` が `[REDACTED]` になる |
| v0.3 | `async_post_call_success_hook` | 非ストリーム応答がマスクされる |
| v0.4 | `async_post_call_streaming_iterator_hook` | SSE で境界割れが block される |
| v0.5 | fingerprint キャッシュ + 再検証 | §6.1 の目標値を満たす |
| v0.6 | nix パッケージ + nixos-reactor 組み込み | `nixos-rebuild build` が通る |
| v1.0 | reversible / audit / MCP hook | - |

v2 以降 (本設計書では扱わない):

- `data["tools"][*]["function"]["parameters"]` の走査
- `tool_calls[*].function.arguments` の走査
- `pre_mcp_call` / `post_mcp_call`
- 構造化 JSON の葉だけを walk する置換
  (agent-guard の `JQ_SHAPE_SAFE_WALK` 相当。`type: "text"` 等のキーを壊さない)

---

## 11. nixos-reactor への組み込み

`machines/*/default.nix` の `services.litellm.package` は現在
`pkgs.unstable.litellm` 固定。guardrail を含めるには litellm の python 環境に
パッケージを注入する必要がある:

```nix
services.litellm = {
  package = pkgs.unstable.litellm.override {
    # litellm の propagatedBuildInputs に guardrail を追加する
  };
  # または pythonEnv を丸ごと差し替える
};
```

採用時は Codex MCP guardrail 側の `nix/package.nix` がどう litellm に
plugin を混ぜているかを先に確認し、同じ経路を使う。
あわせて systemd サービスの `environment` に `GITLEAKS_BINARY` を追加し、
nix store の絶対パスを渡す (PATH 依存を避ける)。

```nix
environment = {
  # ...
  GITLEAKS_BINARY = "${pkgs.unstable.gitleaks}/bin/gitleaks";
};
```

---

## 12. 参考実装

| 対象 | 参照元 | 何を借りるか |
|---|---|---|
| hook 構成 / nix パッケージ | `impure0xntk/LiteLLM-Guardrail-Codex-MCP` | ファイル分割、registry 登録、`data` in-place 書き換えの実証 |
| gitleaks 呼び出し契 | `gramatr/secret-guard` `core/scan.sh` | stdin→gitleaks→JSON→文字列置換の流れ、fail-open の定義 |
| deny + mask ビュー | `JeongJaeSoon/agent-guard` | 長い順置換、`gitleaks.toml` のアンカー付き allowlist |
| 可逆トークン | litellm `presidio.py` | `pii_tokens` の per-request 保持と番号払い出し |
| ストリーム境界 | litellm `presidio.py` | `_coalesce_first_sse_frame` の 64 KB 上限 |
