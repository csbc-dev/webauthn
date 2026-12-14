# 分岐台帳による仕様漏れの検出: webauthn v0.3.0

> **Summary (English).** On 2026-12-15 we looked for gaps in this package's documentation with a *branch ledger*: every statement in the README is turned into questions about what happens when its condition does not hold. 197 questions were written from the README alone and frozen before anything else was read, then checked against CLAUDE.md, the source and the tests, mostly by running them. 58 of them were hits; with 14 rows added while reading the source they make 37 findings (1 high, 19 medium, 17 low). The maintainer decided all of them the same day and the changes were released as **0.4.0**. This is a record of v0.3.0, not a description of how the package behaves now: for that, see the [README](../../README.md). The rest is in Japanese, like the method it reports on.

- 対象: `@csbc-dev/webauthn` v0.3.0(f586549)
- 実施: 2026-12-15。台帳、判定、重さ、修正のすべてを Claude が行った
- 決定: 2026-12-15、メンテナーが、37 項目すべてに推奨案の採用を決めた
- 対応: [PR #4](https://github.com/csbc-dev/webauthn/pull/4)、v0.4.0 で公開
- 全行: [rows.md](rows.md)(211 行。問い、固定時の分類、判定、重さ、確かめ方、対応)

## 結果

README が黙っていた行は 167 行(85%)で、そのうち 101 行は実装だけが決めていた。検出した時点で、既存のテストは単体 286 件とブラウザ 3 件がすべて通っていた。

| 判定 | README から作った行 | 実装を読んで足した行 |
| --- | --- | --- |
| 未決(決まりがないか、成り行きで動いている) | 48 | 7 |
| 食い違い(文書と実装が違う) | 9 | 3 |
| 文書内の食い違い | 1 | 2 |
| **当たりの計** | **58(29%)** | **12(86%)** |
| 実装だけが決めている | 101 | 2 |
| ほかの文書(CLAUDE.md)だけが決めている | 8 | 0 |
| 文書どおり | 28 | 0 |
| 見ていない | 2 | 0 |
| 計 | 197 | 14 |

重さの基準は、照合の前に決めた。

- 高: ふつうの使い方で、間違った状態を黙って見せる、結果を黙って失う、安全の約束が破れる
- 中: 起きる条件が限られる。または、エラーは出るが原因が分からない
- 低: 文書に書けば済む

## 項目と対応

項目の記号は、X が文書と実装の食い違い、M が文書内の食い違い、U が未決を表す。「検査」は、直した動きを固定しているテストの場所である。`Shell` は `__tests__/webAuthnShell.test.ts`、`Core` は `__tests__/webAuthnCore.test.ts`、`handlers` は `__tests__/createWebAuthnHandlers.test.ts`、`browser` は `tests/integration/webauthn.spec.ts` を指す。

### 高

| 項目 | 0.3.0 で起きていたこと | 決定と対応 | 検査 |
| --- | --- | --- | --- |
| U-1 | `normalizeRegistrationUser` を省くと、要求に書かれた `user.id` がそのまま使われた。他人の id に自分のパスキーを登録し、その人としてサインインできた。README は、省いたときの動きを書いていなかった | フックがなければ、登録を 403 で断る | handlers「registration needs somebody to decide whose account it is」 |

### 中

| 項目 | 0.3.0 で起きていたこと | 決定と対応 | 検査 |
| --- | --- | --- | --- |
| X-1 | README は「文言から登録の有無は読めない」としていたが、登録済みの鍵と未知の鍵で文言が違った | 署名の失敗も共通の文言にする。理由は `error.cause` に残す | handlers「answers a bad signature exactly like an unknown credential」 |
| X-2 | 新しい `start()` に追い越された `start()` が、`completed` になっていないのに解決した | `AbortError` で拒否する | Shell「three overlapping start() calls」 |
| X-3 | `start()` と同じ task での `abort()`、要素の削除、`trigger = false` が無視され、登録まで進んだ | 取り消しは、まだ始まっていない `start()` にも効く | Shell「a cancel reaches a start() that has not begun」、browser「in the same task as start() registers nothing」 |
| X-4 | `timeout` 属性が効かなかった。付属のサーバーが必ず `timeout` を返し、そちらが勝つ | 属性は残し、サーバーの値が勝つと書く | 文書 |
| X-5 | `attestation` をサーバーが決めることで、すり替えた認証器を隠せないと書いていたが、検査はなかった | 強制しないと書く。求めた値は検証器に渡す | Core「hands the attestation preference to the verifier」 |
| U-2 | 登録の応答だけが失われると、サーバーでは登録済みなのに要素は `error` になり、やり直しても失敗した | 動きは変えない。`InvalidStateError` の読み方と、`verifying` 中の取り消しの意味を書く | 文書 |
| U-3 | サーバーが答えないと、`challenging` や `verifying` のまま終わらなかった | 要求ごとに 30 秒。`request-timeout` で変えられる | Shell「gives up on a」 |
| U-4 | パスキーを保存できない認証器でも登録が完了し、既定のサインインでは使えなかった | `residentKey` の既定を `required` にする | Core「requires a discoverable credential by default」、browser「cannot hold a discoverable credential」 |
| U-5 | 同じセッションの 2 つのタブで同時に進めると、両方が失敗した | challenge ごとに slot を分ける | Core「one slot for each challenge」、browser「two pages of one session」 |
| U-6 | DB の障害や検証ライブラリの入れ忘れが、400「verify failed」になり、どこにも記録されなかった | 故障は 500 にする。`onError` フックを足す | handlers「verify: refused, not decided, and signed in」 |
| U-7 | `mode` がないか書き間違えると、登録として動いた | 2 つの値以外は、要求の前に `error` にする | Shell「fails before any request, rather than create a passkey」 |
| U-8 | プロパティに `undefined` を入れると、利用者「undefined」で登録された | `null` と `undefined` は属性を消す | Shell「removes the attribute」 |
| U-9 | 要素の定義より前に入れたプロパティが、ずっと効かなかった。エラーも出なかった | 定義のときに取り込む | Shell と browser「assigned before the element」 |
| U-10 | 削除した利用者のサインインが 200 になった | 利用者が見つからないサインインは断る | handlers「refuses a sign-in whose user is gone」 |
| U-11 | 認証が通った後、誰がセッションを作るのかが書かれていなかった | `onAuthenticated` フックを足し、セッションの扱いを書く | handlers「calls onAuthenticated after a sign-in only」 |
| U-12 | `resolveUser` の戻り値が、余分な列ごとブラウザに届いた | `id`、`name`、`displayName` だけを返す | handlers「sends three members of what resolveUser returns」 |
| U-13 | `resolveAuthenticationUserId` が `undefined` を返すと、誰の鍵でも通るサインインになった | `undefined` と空文字は 500 にする。その意味を持つのは `null` だけ | handlers「does not fall back to a usernameless sign-in」 |
| U-14 | `userVerification` の書き間違いで、本人確認の検査が黙って外れた | 起動時に断る | Core「configuration is checked at construction」 |
| U-15 | 前の儀式の後片付けが、次の儀式の `trigger` を消した。`completed` の通知の中で入れた `trigger = true` も消えた | 自分が始めた儀式の終わりにだけ、最後の通知の前に戻す | Shell「trigger stands for the ceremony it started」 |

### 低

| 項目 | 0.3.0 で起きていたこと | 決定と対応 |
| --- | --- | --- |
| X-6 | README は、slot なしや期限切れも「単一の文言」に含めていた | README を実装に合わせる |
| X-7 | `requestHeaders` の関数が verify のときだけ誤ると、「要求の前」ではなく、認証器を動かした後に失敗した | 「その要求の前に」と書き直す |
| X-8 | store は 2 つとも「four methods each」と書いていた。守るべき約束もなかった | 2 つと 4 つに直し、約束を書く |
| X-9 | CLAUDE.md は「内部の区別は `core.error` に残る」としていたが、残っていなかった | 理由を `cause` に残す |
| M-1 | 登録の「別の利用者に登録済み」という文言が、文言で明かさない方針と合わなかった | 登録は失敗させるしかなく、隠せないと書く |
| M-2 | 検証の失敗の既定が、README は 400、CLAUDE.md は 500 だった | 拒否は 400、故障は 500 でそろえる |
| M-3 | README は Node 18+、`package.json` は 20 以上だった | README を直す |
| U-16 | 確認画面が出ている間に要素を移すと、取り消された | 移動では取り消さない |
| U-17 | 使えない鍵や記録が残るときの指針がなかった | 消し方と、ブラウザに知らせてよい場合を書く |
| U-18 | 同時の 2 要求で、複製の検知と重複の検査を抜けられた。カウンタを返さない検証器では、複製の検知が止まった | `put` は上書きしない。`updateCounter` は `false` で断れる。整数でないカウンタは検証器の故障とする |
| U-19 | 型の違う `user` が 500 になった | 400 にする。長すぎる id はフックの誤りなので 500 のまま |
| U-20 | `error` から HTTP の状態が分からず、502 のページ全体が文言に入った | `status` と `phase` を付け、本文は 120 文字まで引く |
| U-21 | W3C の検証手順のうち、`crossOrigin`、id の長さ、`userHandle` を見ていなかった | 初めの 2 つを検査する。`userHandle` は照合しないと書く |
| U-22 | Core のリスナーの例外で、Node のプロセスが落ちる | README に書き、記録には `onError` を勧める |
| U-23 | 認証器の待ち時間を challenge の期限より長くできた | 期限までに縮める |
| U-24 | `resolveSessionId` が `Response` を返すと、セッションとして扱った | 文字列でなければ 500 にする |
| U-25 | 別のタグ名での 2 回目の `bootstrapWebAuthn()` が、黙って無視された | 警告を出す |

当たりに数えなかった 2 つも直した。`requestHeaders` に `Headers` を渡すと黙って空になったことと、`origin` の末尾の `/` などが起動時に分からなかったことである。どちらも、広い側ではなく失敗する側に倒れるので、先に決めた線引きでは当たりにならなかった。

### 推奨案から変えたところ

直す段階で、案の一部を採らなかったものが 3 つある。

- **X-5**: `attestation` の形式を検査する案は採らなかった。同期パスキーは、何を求めても `none` を返すので、正しい利用者の登録が失敗する。自分で作った証明は検査を通るので、守りにもならない。
- **M-1**: 文言をそろえても、登録が失敗すること自体で分かる。W3C も、登録済みの id では失敗させるよう求めている。
- **U-17**: `signalUnknownCredential()` を要素が自動で呼ぶ案は見送った。「登録済み」と断られたときに呼ぶと、使える鍵を消させるおそれがある。

### 残したもの

- `userHandle` の照合、`BE` と `BS` の保存、`attestation` の判断は行わない。理由は README の「What is left to you」に書いた。
- 次の 2 行は確かめていない。利用者の操作なしの `start()`(A-52)と、challenge が遅くて操作の有効時間が切れた場合(W-11)である。

## 進め方

1. 見出しとファイル名だけを見た段階で、範囲、判定の線引き、重さの基準、予想 12 個を書いて固定した。
2. README(308 行)だけを読んで 197 行の台帳を作り、行ごとに分類を付けて固定した(SHA-256 の先頭は `77148999d51f`)。
3. CLAUDE.md、実装、テストの順に照合した。W3C の WebAuthn Level 3 は、該当する箇所だけを原文で確かめた。
4. 211 行のうち 170 行を動かした。`@simplewebauthn/server` 11.0.0 の実物、署名まで計算するソフトウェア認証器、Chromium の仮想認証器を使った。
5. 直した後、同じ確認をもう一度流した。新しいテスト一式を 0.3.0 のコードに当てると、単体 89 件とブラウザ 6 件が落ちる。

## 手法について分かったこと

対象 1 つからの読み取りで、Claude の解釈を含む。

| 出どころ | 行 | 当たり | 中以上の行 |
| --- | --- | --- | --- |
| 自由に挙げた行 | 74 | 19(26%) | 11 |
| 待ちの表 | 25 | 9(36%) | 5 |
| 値の一覧 | 18 | 6(33%) | 4 |
| 入力の構造 | 36 | 7(19%) | 2 |
| 否定と限定の言い切り | 27 | 12(44%) | 5 |
| 決まった問い(例外、再入、破棄の後など) | 17 | 5(29%) | 3 |

1. **否定と限定の言い切りが、いちばん当たった。** 「〜しない」「単一の」「ほとんど」のような言い方を、ほかの機能と組み合わせて動かした。
2. **許す側の意味を持つ値に、書き間違いや取得の失敗が化けた。** U-7、U-13、U-14 がこの型である。期限切れのセッションの `undefined` が「誰の鍵でもよい」に、`"Required"` が「本人確認なし」に、`mode` の書き間違いが「登録」になった。
3. **既存のテストが通っていた理由は 3 通りあった。** 条件を避けて書いている(X-3 は、取り消しの前に `await` を 1 つ置いていた)、途中までしか見ていない(X-4 は、属性を読めることだけを確かめていた)、食い違う動きのほうを固定している(X-2)、である。
4. **README からの行は、X-3 を問えなかった。** 実装を読んで足した行から出た。取り消しは、始まる前、走っている間、相手が処理を終えた後の 3 つに分けて問うのがよい。
5. **推奨案は、直す段階で変わることがある。** 案ごとに、その対処で壊れる正しい使い方を 1 つ探しておくと、早く気付ける。

予想は 12 個のうち 10 個が当たった。外れたのは、CLAUDE.md が黙っている行の 20〜40% を決めているという予想(実際は 5%)と、値の一覧の当たりが全体より低いという予想(33% 対 29%)である。

## 条件

- 判定はすべて Claude が付けた。別の人や AI とは突き合わせていない。
- このリポジトリは公開されていて、Claude には以前の作業の記憶もあった。当たりの割合は、手順だけの力より高めに出ている可能性がある。
- 実装を読んで足した行の 86% は、当たりと見えたものを選んで足した結果で、手順の力とは読めない。
- 実機の認証器、Safari、Firefox では確かめていない。
