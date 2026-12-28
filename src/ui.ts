import {
  bytesToHex,
  computeMACResult,
  generateKey,
  tamperMessage,
  tamperTag,
  verifyMAC,
  type MACResult,
} from './mac.ts';
import {
  clampR,
  computeSteps,
  finalizeAccumulator,
  forgeTag,
  recoverKeyCandidates,
  selectUniqueCandidate,
  singleBlockInteger,
  tagBytesToInteger,
  utf8ByteLength,
  SINGLE_BLOCK_MAX_BYTES,
  type PolyStep,
  type RecoveredKey,
} from './poly-math.ts';

const DEFAULT_MESSAGE = 'Authenticate this message.';
// Key-reuse forgery uses single-block (<=16-byte) messages so two (message,
// tag) pairs uniquely determine (r, s). Defaults are chosen to fit one block.
const DEFAULT_REUSE_MESSAGE_ONE = 'Pay Alice $10';
const DEFAULT_REUSE_MESSAGE_TWO = 'Pay Bob $20';
const DEFAULT_FORGE_MESSAGE = 'Pay Mallory $99';

type StatusTone = 'pending' | 'valid' | 'invalid';
type TabKey = 'what' | 'math' | 'constant-time';

interface ReusePair {
  message: string;
  blockInteger: bigint;
  tagInteger: bigint;
}

interface AppState {
  key: Uint8Array;
  macResult: MACResult | null;
  reservedMessageBytes: string | null;
  keyUsedInReuseExercise: boolean;
  // The two genuine single-block pairs the sender signed under one key, and the
  // key (r, s) an attacker recovers from them. Populated by "Sign Both Messages".
  reusePairOne: ReusePair | null;
  reusePairTwo: ReusePair | null;
  recoveredKey: RecoveredKey | null;
}

interface UIElements {
  keyDisplay: HTMLDivElement;
  messageInput: HTMLTextAreaElement;
  tagDisplay: HTMLDivElement;
  tagHexDisplay: HTMLDivElement;
  tamperedMessageDisplay: HTMLDivElement;
  tamperedByteSummary: HTMLParagraphElement;
  tamperedTagDisplay: HTMLDivElement;
  tamperedTagSummary: HTMLParagraphElement;
  verifyOriginalButton: HTMLButtonElement;
  verifyMessageButton: HTMLButtonElement;
  verifyTagButton: HTMLButtonElement;
  verifyOriginalStatus: HTMLParagraphElement;
  verifyMessageStatus: HTMLParagraphElement;
  verifyTagStatus: HTMLParagraphElement;
  rHexDisplay: HTMLDivElement;
  rDecimalDisplay: HTMLParagraphElement;
  clampCompare: HTMLDivElement;
  mathStepsBody: HTMLTableSectionElement;
  mathStepScope: HTMLParagraphElement;
  mathFinal: HTMLParagraphElement;
  reuseMessageOne: HTMLTextAreaElement;
  reuseMessageTwo: HTMLTextAreaElement;
  reuseTagOne: HTMLDivElement;
  reuseTagTwo: HTMLDivElement;
  reuseWarningBanner: HTMLDivElement;
  forgeMessageInput: HTMLTextAreaElement;
  forgeButton: HTMLButtonElement;
  forgeStep: HTMLParagraphElement;
  forgeRecovered: HTMLDivElement;
  forgeTagDisplay: HTMLDivElement;
  forgeTagHex: HTMLDivElement;
  forgeStatus: HTMLParagraphElement;
  reuseLengthNote: HTMLParagraphElement;
  generateKeyButton: HTMLButtonElement;
  copyKeyButton: HTMLButtonElement;
  computeMacButton: HTMLButtonElement;
  messageStatus: HTMLParagraphElement;
  copyTagButton: HTMLButtonElement;
  showMathButton: HTMLButtonElement;
  computeReuseButton: HTMLButtonElement;
  tabButtons: HTMLButtonElement[];
  tabPanels: HTMLElement[];
  copyKeyStatus: HTMLParagraphElement;
  copyTagStatus: HTMLParagraphElement;
}

function createTemplate(): string {
  return `
    <main class="page-shell" id="main-content" tabindex="-1">
      <button class="theme-toggle" id="theme-toggle" type="button" aria-label="Switch to light mode" title="Switch to light mode">🌙</button>
      <header class="cl-hero">
        <div class="cl-hero-main">
          <h1 class="cl-hero-title">Poly1305</h1>
          <p class="cl-hero-sub">One-Time MAC · GF(2^130-5)</p>
          <p class="cl-hero-desc">
            Compute and verify a Poly1305 tag, watch the message evaluate as a polynomial over the field GF(2^130-5),
            and explore why message authentication loses its guarantee when the one-time key is reused.
          </p>
        </div>
        <aside class="cl-hero-why" aria-label="Why it matters">
          <span class="cl-hero-why-label">WHY IT MATTERS</span>
          <p class="cl-hero-why-text">
            An authentication tag is often the only thing standing between a genuine message and a forged one.
            Poly1305 requires a one-time key. Reusing the same full key for different messages voids its authentication guarantee. The demonstration below uses short classroom messages and can report ambiguity.
          </p>
        </aside>
      </header>
      <aside class="challenge-callout" aria-label="Student challenge">
        <a href="#challenge">🎯 Challenge — write your own attack in Python and measure it →</a>
      </aside>
      <nav class="exhibit-strip" aria-label="Exhibits">
        <ol role="list">
          <li><a class="exhibit-strip-item" href="#mac-playground"><span class="exhibit-strip-num" aria-hidden="true">01</span> MAC Playground</a></li>
          <li><a class="exhibit-strip-item" href="#polynomial-stepper"><span class="exhibit-strip-num" aria-hidden="true">02</span> Polynomial Stepper</a></li>
          <li><a class="exhibit-strip-item" href="#key-reuse-forgery"><span class="exhibit-strip-num" aria-hidden="true">03</span> Forge a Tag by Reusing One Key</a></li>
          <li><a class="exhibit-strip-item" href="#poly1305-notes"><span class="exhibit-strip-num" aria-hidden="true">04</span> Poly1305 Notes</a></li>
          <li><a class="exhibit-strip-item" href="#challenge"><span class="exhibit-strip-num" aria-hidden="true">05</span> Challenge</a></li>
        </ol>
      </nav>

      <section class="lab-section" id="mac-playground" aria-labelledby="playground-heading" tabindex="-1">
        <div class="section-heading-row">
          <div>
            <p class="section-kicker">Section A</p>
            <h2 id="playground-heading">MAC Playground</h2>
          </div>
          <button class="action-button" type="button" id="generate-key-button">Generate New Key</button>
        </div>

        <div class="playground-grid">
          <article class="panel-card">
            <div class="panel-header">
              <div>
                <h3>Key</h3>
                <p class="panel-copy copy-status" id="copy-key-status" role="status"></p>
              </div>
              <button class="ghost-button" type="button" id="copy-key-button" aria-label="Copy key">Copy</button>
            </div>
            <p class="panel-copy">32-byte classroom key. Use a fresh key for each different message. The reuse exercise uses this same key and retires it from the playground.</p>
            <div class="mono-block mono-hex key-display" id="key-display"></div>
          </article>

          <article class="panel-card panel-card--wide">
            <div class="panel-header">
              <h3>Message</h3>
              <button class="action-button" type="button" id="compute-mac-button">Compute MAC</button>
            </div>
            <textarea id="message-input" class="message-input" rows="4" aria-label="Message to authenticate" aria-describedby="message-key-status">${DEFAULT_MESSAGE}</textarea>
            <p class="panel-copy" id="message-key-status" role="status">Ready to authenticate one message with this key.</p>
          </article>

          <article class="panel-card panel-card--wide">
            <div class="panel-header">
              <div>
                <h3>Authentication Tag</h3>
                <p class="panel-copy">128-bit tag (16 bytes)</p>
                <p class="panel-copy copy-status" id="copy-tag-status" role="status"></p>
              </div>
              <button class="ghost-button" type="button" id="copy-tag-button" aria-label="Copy tag" disabled>Copy</button>
            </div>
            <div class="tag-grid" id="tag-display" aria-hidden="true"></div>
            <p class="tag-legend">
              Each square is one of the 16 tag bytes. <strong>Color = byte value:</strong>
              <span class="tag-legend-scale" aria-hidden="true"></span>
              <span class="tag-legend-ends"><span>0x00</span><span>0xFF</span></span>
              Hover a square for its exact value.
            </p>
            <div class="mono-inline mono-hex" id="tag-hex-display"></div>
          </article>
        </div>

        <div class="scenario-grid">
          <article class="scenario-card">
            <h3>Scenario 1 — Verify Original</h3>
            <p class="scenario-copy" id="verify-original-scope">VALID means the tag matches these message bytes under this key. The receiving protocol needs a separate replay check to tell whether it already accepted these bytes.</p>
            <button class="action-button" type="button" id="verify-original-button" aria-describedby="verify-original-scope" disabled>Verify Original</button>
            <p class="scenario-status" id="verify-original-status" role="status" aria-live="polite" aria-atomic="true">Awaiting MAC</p>
          </article>

          <article class="scenario-card">
            <h3>Scenario 2 — Tamper Message</h3>
            <p class="scenario-copy">Modified message shown below: original plus a single trailing space.</p>
            <div class="preview-block" id="tampered-message-display"></div>
            <p class="scenario-copy" id="tampered-byte-summary"></p>
            <p class="scenario-copy">This check compares the original tag with the changed bytes and reveals only the verdict.</p>
            <button class="action-button" type="button" id="verify-message-button" disabled>Verify Tampered Message</button>
            <p class="scenario-status" id="verify-message-status" role="status" aria-live="polite" aria-atomic="true">Awaiting MAC</p>
          </article>

          <article class="scenario-card">
            <h3>Scenario 3 — Tamper Tag</h3>
            <p class="scenario-copy">The original message is preserved, but the lowest bit of byte 9 (index 8) of the tag is flipped — a one-bit change.</p>
            <div class="tag-grid tag-grid--compact" id="tampered-tag-display" aria-hidden="true"></div>
            <p class="scenario-copy" id="tampered-tag-summary"></p>
            <button class="action-button" type="button" id="verify-tag-button" disabled>Verify Tampered Tag</button>
            <p class="scenario-status" id="verify-tag-status" role="status" aria-live="polite" aria-atomic="true">Awaiting MAC</p>
          </article>
        </div>
      </section>

      <section class="lab-section" id="polynomial-stepper" aria-labelledby="stepper-heading">
        <div class="section-heading-row">
          <div>
            <p class="section-kicker">Section B</p>
            <h2 id="stepper-heading">Polynomial Stepper</h2>
          </div>
          <button class="action-button" type="button" id="show-math-button">Show Math</button>
        </div>

        <p class="stepper-intro">
          Poly1305 does its arithmetic in a <strong>finite field</strong> — a number system with a fixed set of
          values where add and multiply always “wrap around” a chosen prime, here <code>p = 2¹³⁰ − 5</code> (written
          <strong>GF(2¹³⁰−5)</strong>). The polynomial bound uses this field and a uniformly chosen clamped multiplier.
          The single-attempt authentication bound also depends on message length and an independent one-time pad. Two
          values come from the key: <strong>r</strong>, the fixed multiplier used every step, and <strong>s</strong>,
          added once at the very end.
        </p>

        <div class="math-summary-grid">
          <article class="panel-card">
            <div class="panel-header">
              <h3>Clamped r</h3>
            </div>
            <div class="mono-block mono-hex" id="r-hex-display"></div>
            <p class="math-decimal" id="r-decimal-display"></p>
            <details class="inline-glossary">
              <summary>What is clamping?</summary>
              <p class="inline-glossary-copy">
                Before use, 22 specific bits of the key's first 16 bytes are forced to <code>0</code>. This
                <strong>clamping</strong> is a <em>performance</em> measure, not a hardening one: it keeps
                <code>r</code> small enough that the field multiplication can run in fast fixed-width limbs without
                carry overflow. Bernstein describes it as sacrificing a little security to simplify and accelerate
                implementations &mdash; and that is the honest direction of the trade. Zeroing 22 bits shrinks
                <code>r</code>'s space from 2<sup>128</sup> to 2<sup>106</sup>, which is exactly where the
                2<sup>106</sup> in Poly1305's forgery bound comes from. The highlighted boxes mark whole bytes.
                With byte indices starting at zero, clear the high four bits in bytes 3, 7, 11 and 15
                (mask <code>0x0f</code>), and the low two bits in bytes 4, 8 and 12
                (mask <code>0xfc</code>). The outline marks bytes whose values actually changed.
              </p>
              <div class="clamp-compare" id="clamp-compare" role="region" aria-label="Key bytes before and after clamping" tabindex="0"></div>
            </details>
          </article>
          <article class="panel-card">
            <div class="panel-header">
              <h3>Prime Field</h3>
            </div>
            <div class="mono-block">p = 2^130 - 5</div>
            <p class="math-decimal">1361129467683753853853498429727072845819</p>
            <p class="panel-copy">Each row shows the sum and product before reduction. The last column reduces the product modulo this prime to give the next accumulator.</p>
          </article>
        </div>

        <p class="stepper-recurrence">
          Each block updates a running accumulator with the same recurrence:
          <code>acc ← ((acc + block) × r) mod p</code>. The table breaks that into its three stages so you can
          follow how <strong>Acc After</strong> is built — the block is <em>added</em> first (this is what makes the
          message blocks the coefficients of a polynomial in <code>r</code>), then multiplied by the fixed
          <code>r</code>, then reduced mod <code>p</code>.
        </p>

        <p id="math-step-scope" role="status"></p>
        <p class="table-hint">Scroll the table sideways to see every column.</p>
        <div class="table-shell" tabindex="0" role="region" aria-label="Poly1305 accumulator steps, scroll horizontally to see all columns">
          <table class="math-table">
            <caption class="sr-only">
              Up to four Poly1305 blocks. Each row shows the block value, then the three stages of the recurrence:
              accumulator plus block, that sum times the fixed r, and the result reduced mod p to give the next accumulator.
            </caption>
            <thead>
              <tr>
                <th scope="col">Block #</th>
                <th scope="col">Block (hex)</th>
                <th scope="col">Block Value</th>
                <th scope="col">Acc Before</th>
                <th scope="col">Acc + Block</th>
                <th scope="col">(Acc + Block) × r</th>
                <th scope="col">mod p → Acc After</th>
              </tr>
            </thead>
            <tbody id="math-steps-body"></tbody>
          </table>
        </div>

        <p class="section-footnote">
          <strong>r</strong> is the fixed multiplier derived from the first half of the key (shown above as “Clamped r”); it is the same in every row.
          The table shows up to four blocks. After processing every message block, read the last 16 key bytes
          as the little-endian integer <strong>s</strong>. Reduce <code>(acc + s) mod 2¹²⁸</code> and write that
          integer as 16 bytes, least significant byte first, to get the tag.
        </p>
        <p class="section-footnote" id="math-final"></p>
      </section>

      <section class="lab-section" id="key-reuse-forgery" aria-labelledby="reuse-heading">
        <div class="section-heading-row">
          <div>
            <p class="section-kicker">Section C</p>
            <h2 id="reuse-heading">Forge a Tag by Reusing One Key</h2>
          </div>
          <button class="action-button action-button--danger" type="button" id="compute-reuse-button">Step 1 · Sign Both Messages (Same Key)</button>
        </div>

        <p class="reuse-intro">
          Poly1305 is a <strong>one-time</strong> MAC: safe for exactly one message per key.
          Below, the sender breaks that rule and signs <em>two</em> short messages with the same key.
          The resulting tags can leave multiple candidates. The exercise reports that ambiguity and offers
          the third-message check only when the classroom example determines one candidate.
        </p>

        <div class="attack-lane">
          <div class="attack-step">
            <p class="attack-step-label"><span class="attack-step-num">1</span> Two genuine (message, tag) pairs under one key</p>
            <div class="reuse-grid">
              <article class="panel-card">
                <h3>Message 1 (signed by sender)</h3>
                <textarea id="reuse-message-one" class="message-input" rows="2" aria-label="Key reuse message 1">${DEFAULT_REUSE_MESSAGE_ONE}</textarea>
                <div class="mono-inline mono-hex" id="reuse-tag-one"></div>
              </article>
              <article class="panel-card">
                <h3>Message 2 (signed by sender)</h3>
                <textarea id="reuse-message-two" class="message-input" rows="2" aria-label="Key reuse message 2">${DEFAULT_REUSE_MESSAGE_TWO}</textarea>
                <div class="mono-inline mono-hex" id="reuse-tag-two"></div>
              </article>
            </div>
            <p class="reuse-length-note" id="reuse-length-note"></p>
          </div>

          <div class="attack-step">
            <p class="attack-step-label"><span class="attack-step-num">2</span> Attacker solves the two tag equations for the secret r and s</p>
            <div class="attack-solve" id="forge-recovered" role="region" aria-label="Recovered secret key values" tabindex="0">
              <p class="attack-solve-empty">Run step 1, type a forged message, then forge to reveal the recovered r and s here.</p>
            </div>
          </div>

          <div class="attack-step">
            <p class="attack-step-label"><span class="attack-step-num">3</span> Forge a tag for a message the sender never signed</p>
            <article class="panel-card">
              <div class="panel-header">
                <div>
                  <h3>Forged message (you choose)</h3>
                  <p class="panel-copy">Up to 16 bytes (one Poly1305 block).</p>
                </div>
                <button class="action-button action-button--danger" type="button" id="forge-button" disabled>Forge Tag</button>
              </div>
              <textarea id="forge-message-input" class="message-input" rows="2" aria-label="Message to forge a tag for">${DEFAULT_FORGE_MESSAGE}</textarea>
              <p class="panel-copy" id="forge-step">Forged tag (computed from the stolen r and s):</p>
              <div class="tag-grid tag-grid--compact" id="forge-tag-display" aria-hidden="true"></div>
              <div class="mono-inline mono-hex" id="forge-tag-hex"></div>
              <p class="scenario-status" id="forge-status" role="status" aria-live="polite" aria-atomic="true">Awaiting forgery</p>
            </article>
          </div>
        </div>

        <div class="warning-banner" id="reuse-warning-banner" role="alert" hidden>
          <strong>⚠ Key broken.</strong>
          <span>A message the sender never signed just verified as VALID under their key. That is why a Poly1305 key must authenticate only ONE message.</span>
        </div>

        <details class="explanation-details">
          <summary>How the forgery works (the algebra)</summary>
          <p>
            A single-block message has the tag equation <code>tag = ((c · r) mod p + s) mod 2¹²⁸</code>,
            where <code>c</code> is the message's padded block integer (public) and <code>(r, s)</code> is the
            secret key. Two pairs under the same key give two equations. Subtracting them cancels <code>s</code>,
            leaving <code>(c₁ − c₂)·r ≡ (t₁ − t₂) + Δ·2¹²⁸ (mod p)</code> with only a tiny integer wrap term
            <code>Δ</code> unknown. Each of the nine possible <code>Δ</code> values gives one candidate
            <code>r</code>; the ones that are not a valid clamped <code>r</code> (below 2¹²⁴ and matching the clamp
            mask) or that fail to reproduce the second tag are thrown away. No brute force — just algebra.
          </p>
          <p>
            Usually exactly one candidate survives and it is the sender's real <code>r</code>, after which any new
            message is trivially forgeable. It is not guaranteed, though: candidates for neighbouring <code>Δ</code>
            differ by <code>2¹²⁸·(c₁ − c₂)⁻¹ (mod p)</code>, so when the two messages are very close — one byte
            apart, same length — that gap is small enough that several candidates look like valid clamped keys and
            reproduce both tags. Then two pairs genuinely are not enough and this demo says so instead of forging
            from a guess; a real attacker would capture a third tag.
          </p>
          <p id="reuse-aead-nonce">
            ChaCha20-Poly1305 derives its one-time authentication key from the encryption key and nonce.
            Use a different nonce for every encryption under the same key. Repeating the nonce under that
            key repeats the Poly1305 key and violates the one-time authentication guarantee.
            See <a href="https://www.rfc-editor.org/rfc/rfc8439.html#section-2.6">RFC 8439 §2.6</a>.
          </p>
        </details>
      </section>

      <section class="lab-section" id="poly1305-notes" aria-labelledby="info-heading">
        <div class="section-heading-row">
          <div>
            <p class="section-kicker">Reference</p>
            <h2 id="info-heading">Poly1305 Notes</h2>
          </div>
        </div>

        <div class="info-tabs" role="tablist" aria-label="Poly1305 reference tabs">
          <button class="tab-button is-active" id="tab-what" data-tab="what" type="button" role="tab" aria-selected="true" aria-controls="panel-what">What Poly1305 Is</button>
          <button class="tab-button" id="tab-math" data-tab="math" type="button" role="tab" aria-selected="false" aria-controls="panel-math">The Math</button>
          <button class="tab-button" id="tab-constant-time" data-tab="constant-time" type="button" role="tab" aria-selected="false" aria-controls="panel-constant-time">Constant-Time Verification</button>
        </div>

        <div class="info-panels">
          <div class="info-panel is-active" id="panel-what" data-panel="what" role="tabpanel" aria-labelledby="tab-what" tabindex="0">
            <p>
              Poly1305 is a one-time MAC. Reusing its 32-byte key destroys the security model, so the same key must never
              authenticate two different messages. For two distinct messages of at most L bytes, Bernstein's Theorem 3.3
              bounds a fixed hash difference at 8 × ceil(L/16) / 2^106 with a uniform clamped multiplier. With an independent
              uniform one-time pad, this gives the changed-message bound for one attempt after seeing the original tag.
              At L = 16 it is 2^-103. Blind guessing a uniform tag succeeds with probability 2^-128. Multiple attempts and
              complete constructions such as Poly1305-AES and ChaCha20-Poly1305 require separate security bounds.
            </p>
            <p>
              It was designed by Daniel J. Bernstein and evaluates a polynomial over GF(2^130-5). Verification must also
              be constant time: comparing tags with early exits creates a timing side channel.
            </p>
            <p>
              ChaCha20-Poly1305 derives the Poly1305 key from the encryption key and nonce. Use a unique nonce for
              each encryption under the same key and verify the full authentication tag before accepting the plaintext.
              The surrounding protocol chooses the associated data and enforces replay protection. A valid tag can
              also accompany a message the recipient has already accepted. For standalone Poly1305, supply a one-time key
              for each distinct message. See <a href="https://www.rfc-editor.org/rfc/rfc8439.html#section-2.8">RFC 8439 §2.8</a>
              and <a href="https://www.rfc-editor.org/rfc/rfc5116.html#section-1.2">RFC 5116 §1.2</a>.
            </p>
          </div>

          <div class="info-panel" id="panel-math" data-panel="math" role="tabpanel" aria-labelledby="tab-math" tabindex="0" hidden>
            <p>
              The message is split into blocks of up to 16 bytes. Only the last block can be shorter.
              Each block is interpreted as a little-endian integer after a
              single 0x01 byte is appended, and the accumulator evolves as accumulator = (accumulator + block) * r mod p.
            </p>
            <p>
              The first 16 bytes of the key become r after clamping, while the last 16 bytes become s. After all blocks
              are processed, the final tag is (accumulator + s) mod 2^128.
            </p>
            <p>
              Clamping r zeroes 22 bits so that implementations can multiply in fast fixed-width limbs without carry
              overflow. It buys speed, not security: r then ranges over 2^106 values instead of 2^128, and that is
              precisely the 2^106 in the 8*ceil(L/16) / 2^106 forgery bound above. An implementation that skipped
              clamping would be incompatible with Poly1305 and would change the multiplier distribution.
              The prime p = 2^130 - 5 is chosen because it supports
              efficient reduction while remaining large enough for the padded 16-byte blocks Poly1305 consumes.
            </p>
          </div>

          <div class="info-panel" id="panel-constant-time" data-panel="constant-time" role="tabpanel" aria-labelledby="tab-constant-time" tabindex="0" hidden>
            <p>
              For online ChaCha20-Poly1305, <a href="https://www.rfc-editor.org/rfc/rfc8439.html#section-4">RFC 8439 §4</a>
              requires the full tag and a constant-time comparison. A comparison that stops at the first mismatch
              can expose how much of the supplied tag matched if the work is observable.
            </p>
            <p>
              This browser verifier rejects a wrong-length tag before comparison. For a full 16-byte tag it
              recomputes the expected tag, XORs all 16 byte pairs, and accepts only when the OR of those differences is zero.
              The lesson demonstrates the fixed loop in the source. It does not measure execution time or establish
              constant-time behavior in a JavaScript engine.
            </p>
          </div>
        </div>
      </section>

      <section id="challenge" class="challenge-shell" aria-label="Challenge"></section>
    </main>
  `;
}

function requireElement<T extends Element>(root: ParentNode, selector: string): T {
  const element = root.querySelector<T>(selector);

  if (!element) {
    throw new Error(`Missing required element: ${selector}`);
  }

  return element;
}

function collectElements(root: HTMLDivElement): UIElements {
  return {
    keyDisplay: requireElement(root, '#key-display'),
    messageInput: requireElement(root, '#message-input'),
    tagDisplay: requireElement(root, '#tag-display'),
    tagHexDisplay: requireElement(root, '#tag-hex-display'),
    tamperedMessageDisplay: requireElement(root, '#tampered-message-display'),
    tamperedByteSummary: requireElement(root, '#tampered-byte-summary'),
    tamperedTagDisplay: requireElement(root, '#tampered-tag-display'),
    tamperedTagSummary: requireElement(root, '#tampered-tag-summary'),
    verifyOriginalButton: requireElement(root, '#verify-original-button'),
    verifyMessageButton: requireElement(root, '#verify-message-button'),
    verifyTagButton: requireElement(root, '#verify-tag-button'),
    verifyOriginalStatus: requireElement(root, '#verify-original-status'),
    verifyMessageStatus: requireElement(root, '#verify-message-status'),
    verifyTagStatus: requireElement(root, '#verify-tag-status'),
    rHexDisplay: requireElement(root, '#r-hex-display'),
    rDecimalDisplay: requireElement(root, '#r-decimal-display'),
    clampCompare: requireElement(root, '#clamp-compare'),
    mathStepsBody: requireElement(root, '#math-steps-body'),
    mathStepScope: requireElement(root, '#math-step-scope'),
    mathFinal: requireElement(root, '#math-final'),
    reuseMessageOne: requireElement(root, '#reuse-message-one'),
    reuseMessageTwo: requireElement(root, '#reuse-message-two'),
    reuseTagOne: requireElement(root, '#reuse-tag-one'),
    reuseTagTwo: requireElement(root, '#reuse-tag-two'),
    reuseWarningBanner: requireElement(root, '#reuse-warning-banner'),
    forgeMessageInput: requireElement(root, '#forge-message-input'),
    forgeButton: requireElement(root, '#forge-button'),
    forgeStep: requireElement(root, '#forge-step'),
    forgeRecovered: requireElement(root, '#forge-recovered'),
    forgeTagDisplay: requireElement(root, '#forge-tag-display'),
    forgeTagHex: requireElement(root, '#forge-tag-hex'),
    forgeStatus: requireElement(root, '#forge-status'),
    reuseLengthNote: requireElement(root, '#reuse-length-note'),
    generateKeyButton: requireElement(root, '#generate-key-button'),
    copyKeyButton: requireElement(root, '#copy-key-button'),
    computeMacButton: requireElement(root, '#compute-mac-button'),
    messageStatus: requireElement(root, '#message-key-status'),
    copyTagButton: requireElement(root, '#copy-tag-button'),
    showMathButton: requireElement(root, '#show-math-button'),
    computeReuseButton: requireElement(root, '#compute-reuse-button'),
    tabButtons: Array.from(root.querySelectorAll<HTMLButtonElement>('[data-tab]')),
    tabPanels: Array.from(root.querySelectorAll<HTMLElement>('[data-panel]')),
    copyKeyStatus: requireElement(root, '#copy-key-status'),
    copyTagStatus: requireElement(root, '#copy-tag-status'),
  };
}

// Map a byte 0x00..0xFF to a hue: 0x00 -> blue (220deg), 0xFF -> red (0deg).
// The color is a readable fingerprint of the byte's value, not decoration.
function byteHue(byte: number): number {
  return 220 - Math.round((byte / 255) * 220);
}

function renderTagCells(bytes: Uint8Array, tamperedIndex?: number, animateFlip = false): string {
  return Array.from({ length: 16 }, (_, index) => {
    const byte = bytes[index] ?? 0;
    const hue = byteHue(byte);
    const hex = byte.toString(16).padStart(2, '0').toUpperCase();
    const isTampered = tamperedIndex === index;
    const modifier =
      (isTampered ? ' tag-cell--tampered' : '') + (isTampered && animateFlip ? ' tag-cell--flipping' : '');
    // title = hover tooltip; aria-label carries the value + tamper note so the
    // meaning survives for screen readers (color is never the only channel).
    const label = `Byte ${index + 1} of 16: 0x${hex}${isTampered ? ', flipped by the tamper' : ''}`;

    return `
      <span
        class="tag-cell${modifier}"
        style="--tag-color: hsl(${hue}deg 74% 58%);"
        title="Byte ${index + 1}: 0x${hex} — cell color encodes this value (0x00 blue → 0xFF red)"
        aria-label="${label}"
      >${hex}</span>
    `;
  }).join('');
}

function clampRBytes(key: Uint8Array): Uint8Array {
  const clamped = new Uint8Array(key.slice(0, 16));
  clamped[3] &= 0x0f;
  clamped[7] &= 0x0f;
  clamped[11] &= 0x0f;
  clamped[15] &= 0x0f;
  clamped[4] &= 0xfc;
  clamped[8] &= 0xfc;
  clamped[12] &= 0xfc;
  return clamped;
}

// Indices whose HIGH nibble (top 4 bits) is zeroed by clamping, and those whose
// low 2 bits are zeroed. Used to highlight exactly which bits clamping touches.
const CLAMP_HIGH_NIBBLE = new Set([3, 7, 11, 15]);
const CLAMP_LOW_BITS = new Set([4, 8, 12]);

// Render the first 16 key bytes before and after clamping, highlighting each
// byte that changes. Purely illustrative — the real clampR drives the math.
function renderClampCompare(elements: UIElements, key: Uint8Array): void {
  const before = key.slice(0, 16);
  const after = clampRBytes(key);
  const cell = (label: string, bytes: Uint8Array, showMask: boolean): string => {
    const cells = Array.from({ length: 16 }, (_, i) => {
      const hex = bytes[i].toString(16).padStart(2, '0').toUpperCase();
      const clampedHere = CLAMP_HIGH_NIBBLE.has(i) || CLAMP_LOW_BITS.has(i);
      const changed = before[i] !== after[i];
      const cls =
        'clamp-byte' +
        (showMask && clampedHere ? ' clamp-byte--masked' : '') +
        (!showMask && changed ? ' clamp-byte--changed' : '');
      return `<span class="${cls}">${hex}</span>`;
    }).join('');
    return `<div class="clamp-line"><span class="clamp-line-label">${label}</span><span class="clamp-bytes">${cells}</span></div>`;
  };
  elements.clampCompare.innerHTML =
    cell('Key bytes 0–15 (before)', before, true) + cell('Clamped r (after)', after, false);
}

function setStatus(element: HTMLParagraphElement, text: string, tone: StatusTone): void {
  // Avoid re-writing identical text so the aria-live region does not re-announce
  // unchanged states (e.g. "Awaiting MAC" on every keystroke).
  if (element.textContent !== text) {
    element.textContent = text;
  }
  element.className = `scenario-status scenario-status--${tone}`;
}

function setVerificationEnabled(elements: UIElements, enabled: boolean): void {
  elements.verifyOriginalButton.disabled = !enabled;
  elements.verifyMessageButton.disabled = !enabled;
  elements.verifyTagButton.disabled = !enabled;
}

function renderPlaceholderMathRow(elements: UIElements): void {
  elements.mathStepsBody.innerHTML = `
    <tr>
      <td colspan="7" class="math-empty">Accumulator steps will appear here.</td>
    </tr>
  `;
}

function resetMathPanel(elements: UIElements, key: Uint8Array): void {
  elements.mathStepScope.textContent = 'Click Show Math to inspect the current message blocks.';
  elements.rHexDisplay.textContent = bytesToHex(clampRBytes(key));
  elements.rDecimalDisplay.textContent = 'Run Show Math to compute the accumulator steps for the current message.';
  renderClampCompare(elements, key);
  renderPlaceholderMathRow(elements);
  elements.mathFinal.textContent = '';
}

function renderMathRows(elements: UIElements, steps: PolyStep[], key: Uint8Array, totalBlocks: number): void {
  const clampedRHex = bytesToHex(clampRBytes(key));
  const clampedRDecimal = clampR(key.subarray(0, 16)).toString();

  elements.rHexDisplay.textContent = clampedRHex;
  elements.rDecimalDisplay.textContent = clampedRDecimal;
  renderClampCompare(elements, key);

  if (steps.length === totalBlocks) {
    const accumulator = BigInt(steps.at(-1)?.accumulatorAfter ?? '0');
    const pad = key.subarray(16, 32);
    const tag = finalizeAccumulator(accumulator, pad);
    elements.mathFinal.textContent =
      `Final tag: (${accumulator} + ${tagBytesToInteger(pad)}) mod 2¹²⁸, encoded as ${bytesToHex(tag)}.`;
  }

  if (steps.length === 0) {
    elements.mathStepScope.textContent = 'The empty message has no blocks.';
    elements.mathStepsBody.innerHTML = `
      <tr>
        <td colspan="7" class="math-empty">This message has no bytes, so there are no Poly1305 blocks. The accumulator stays zero and the tag equals the 16-byte pad s (key bytes 16–31).</td>
      </tr>
    `;
    return;
  }

  if (steps.length < totalBlocks) {
    elements.mathStepScope.textContent =
      `Showing the first ${steps.length} of ${totalBlocks} blocks. The last row is an intermediate accumulator. The MAC uses all ${totalBlocks} blocks.`;
  } else {
    const count = totalBlocks === 1 ? '1 block' : `all ${totalBlocks} blocks`;
    elements.mathStepScope.textContent = `Showing ${count}. The last row gives the final accumulator.`;
  }

  const rowsHtml = steps
    .map(
      (step, index) => `
        <tr class="math-row" style="animation-delay: ${index * 120}ms;">
          <td>${step.blockIndex + 1}</td>
          <td class="mono-cell mono-cell--hex">${step.blockHex}</td>
          <td class="mono-cell">${step.blockValue}</td>
          <td class="mono-cell">${step.accumulatorBefore}</td>
          <td class="mono-cell math-cell--add" style="animation-delay: ${index * 120 + 40}ms;">${step.sumBeforeMultiply}</td>
          <td class="mono-cell math-cell--mul" style="animation-delay: ${index * 120 + 80}ms;">${step.productBeforeReduce}</td>
          <td class="mono-cell math-cell--acc" style="animation-delay: ${index * 120 + 120}ms;">${step.accumulatorAfter}</td>
        </tr>
      `,
    )
    .join('');

  // Annotate the very first row so the huge "Block Value" numbers stop looking
  // arbitrary: they are the block's bytes with a 0x01 appended, read little-endian.
  const firstBlockBytes = steps[0].blockHex.match(/.{1,2}/g)?.join(' ') ?? steps[0].blockHex;
  const annotation = `
    <tr class="math-annotation-row">
      <td colspan="7">
        <p class="math-annotation">
          <strong>Reading block 1:</strong> take the block's bytes
          <code>${firstBlockBytes}</code>, append a single <code>01</code> padding byte, and read the result
          <em>little-endian</em> (least-significant byte first) as an integer — that is the
          <strong>${steps[0].blockValue}</strong> in the Block Value column. The <code>01</code> marks where this
          block ends. For example, one zero byte encodes as 256, while two zero bytes encode as 65,536. This distinction is for the encoded block. The final MAC is a fixed 128-bit tag.
        </p>
      </td>
    </tr>
  `;

  elements.mathStepsBody.innerHTML = annotation + rowsHtml;
}

function renderKey(elements: UIElements, key: Uint8Array): void {
  elements.keyDisplay.textContent = bytesToHex(key);
}

function renderTagDisplays(elements: UIElements, tag: Uint8Array | null): void {
  elements.tagDisplay.innerHTML = tag ? renderTagCells(tag) : '';
  elements.tagHexDisplay.textContent = tag ? bytesToHex(tag) : 'Awaiting MAC';
  const alteredTag = tag ? tamperTag(tag) : null;
  elements.tamperedTagDisplay.innerHTML = alteredTag ? renderTagCells(alteredTag, 8) : '';
  elements.tamperedTagSummary.textContent = tag && alteredTag
    ? `Byte 9: 0x${bytesToHex(tag.subarray(8, 9))} → 0x${bytesToHex(alteredTag.subarray(8, 9))} (XOR 0x01).`
    : '';
  elements.copyTagButton.disabled = tag === null;
}

function updateTamperedMessagePreview(elements: UIElements): void {
  const original = elements.messageInput.value;
  const modified = tamperMessage(original);
  const encoder = new TextEncoder();
  const originalLength = encoder.encode(original).length;
  const modifiedLength = encoder.encode(modified).length;
  elements.tamperedMessageDisplay.textContent = modified;
  elements.tamperedByteSummary.textContent =
    `Added 0x20 (space). UTF-8 length: ${originalLength} → ${modifiedLength} bytes.`;
}

function shortHex(hex: string): string {
  return hex.length <= 24 ? hex : `${hex.slice(0, 14)}…${hex.slice(-8)}`;
}

// Live byte-length note so the learner sees why a message is (or isn't) a single
// block. Returns true when the message fits one Poly1305 block (<= 16 bytes).
function updateReuseLengthNote(elements: UIElements): boolean {
  const lenOne = utf8ByteLength(elements.reuseMessageOne.value);
  const lenTwo = utf8ByteLength(elements.reuseMessageTwo.value);
  const lenForge = utf8ByteLength(elements.forgeMessageInput.value);
  const allFit =
    lenOne <= SINGLE_BLOCK_MAX_BYTES && lenTwo <= SINGLE_BLOCK_MAX_BYTES && lenForge <= SINGLE_BLOCK_MAX_BYTES;
  const over: string[] = [];
  if (lenOne > SINGLE_BLOCK_MAX_BYTES) over.push('Message 1');
  if (lenTwo > SINGLE_BLOCK_MAX_BYTES) over.push('Message 2');
  if (lenForge > SINGLE_BLOCK_MAX_BYTES) over.push('the forged message');

  if (allFit) {
    elements.reuseLengthNote.textContent = `Message 1: ${lenOne} B · Message 2: ${lenTwo} B · Forge: ${lenForge} B — each input is at most 16 bytes. An empty input contributes zero blocks.`;
    elements.reuseLengthNote.classList.remove('reuse-length-note--over');
  } else {
    const names = over.join(' and ');
    const subject = names.charAt(0).toUpperCase() + names.slice(1);
    elements.reuseLengthNote.textContent = `${subject} ${over.length === 1 ? 'exceeds' : 'exceed'} 16 bytes. This classroom exercise supports inputs up to 16 bytes. The one-time-key requirement also applies to longer messages.`;
    elements.reuseLengthNote.classList.add('reuse-length-note--over');
  }
  return allFit;
}

function renderForgeEmpty(elements: UIElements): void {
  elements.forgeRecovered.innerHTML =
    '<p class="attack-solve-empty">Run step 1, type a forged message, then forge to reveal the recovered r and s here.</p>';
  elements.forgeTagDisplay.replaceChildren();
  elements.forgeTagHex.textContent = 'Awaiting result';
  setStatus(elements.forgeStatus, 'Awaiting forgery', 'pending');
}

function resetReuseSection(elements: UIElements): void {
  elements.reuseTagOne.textContent = 'Awaiting tag';
  elements.reuseTagTwo.textContent = 'Awaiting tag';
  elements.reuseWarningBanner.hidden = true;
  elements.forgeButton.disabled = true;
  renderForgeEmpty(elements);
  updateReuseLengthNote(elements);
}

function playgroundBytes(elements: UIElements): string {
  return bytesToHex(new TextEncoder().encode(elements.messageInput.value));
}

function syncPlaygroundKey(elements: UIElements, state: AppState): boolean {
  const used = state.reservedMessageBytes !== null;
  const needsFreshKey = state.keyUsedInReuseExercise ||
    (used && state.reservedMessageBytes !== playgroundBytes(elements));
  elements.computeMacButton.disabled = needsFreshKey;
  elements.showMathButton.disabled = needsFreshKey;
  const messageStatus = state.keyUsedInReuseExercise
    ? 'Generate a new key. The classroom reuse exercise used this key.'
    : needsFreshKey
    ? 'Generate a new key before authenticating these changed message bytes.'
    : state.macResult
      ? 'Tag computed. This key is reserved for these message bytes.'
    : used
      ? 'This key is reserved for these message bytes.'
      : 'Ready to authenticate one message with this key.';
  if (elements.messageStatus.textContent !== messageStatus) {
    elements.messageStatus.textContent = messageStatus;
  }
  if (needsFreshKey) {
    elements.mathStepScope.textContent = 'Generate a fresh key to inspect these message blocks.';
  }
  return !needsFreshKey;
}

function clearComputedOutputs(elements: UIElements, state: AppState): void {
  state.macResult = null;
  elements.copyKeyStatus.textContent = '';
  elements.copyTagStatus.textContent = '';
  renderTagDisplays(elements, null);
  setVerificationEnabled(elements, false);
  setStatus(elements.verifyOriginalStatus, 'Awaiting MAC', 'pending');
  setStatus(elements.verifyMessageStatus, 'Awaiting MAC', 'pending');
  setStatus(elements.verifyTagStatus, 'Awaiting MAC', 'pending');
  updateTamperedMessagePreview(elements);
  resetMathPanel(elements, state.key);
  syncPlaygroundKey(elements, state);
}

async function copyText(
  text: string,
  announcer: HTMLParagraphElement,
  label: 'Key' | 'Tag',
  isCurrent: () => boolean,
): Promise<void> {
  announcer.textContent = '';
  try {
    await navigator.clipboard.writeText(text);
    announcer.textContent = isCurrent()
      ? `${label} copied to clipboard.`
      : `Earlier ${label.toLowerCase()} copied to clipboard. The displayed inputs changed.`;
  } catch {
    announcer.textContent = isCurrent()
      ? `Could not copy ${label.toLowerCase()} to clipboard.`
      : `Could not copy the earlier ${label.toLowerCase()} to clipboard.`;
  }
}

function activateTab(elements: UIElements, activeTab: TabKey): void {
  for (const button of elements.tabButtons) {
    const isActive = button.dataset.tab === activeTab;
    button.classList.toggle('is-active', isActive);
    button.setAttribute('aria-selected', String(isActive));
    button.tabIndex = isActive ? 0 : -1;
  }

  for (const panel of elements.tabPanels) {
    const isActive = panel.dataset.panel === activeTab;
    panel.classList.toggle('is-active', isActive);
    panel.hidden = !isActive;
  }
}

function wireTabs(elements: UIElements): void {
  for (const button of elements.tabButtons) {
    button.addEventListener('click', () => {
      activateTab(elements, button.dataset.tab as TabKey);
      button.focus();
    });
  }

  const tablist = elements.tabButtons[0]?.parentElement;
  if (tablist) {
    tablist.addEventListener('keydown', (event: KeyboardEvent) => {
      const current = elements.tabButtons.findIndex((b) => b === document.activeElement);
      if (current === -1) return;

      let next = current;
      if (event.key === 'ArrowRight') next = (current + 1) % elements.tabButtons.length;
      else if (event.key === 'ArrowLeft') next = (current - 1 + elements.tabButtons.length) % elements.tabButtons.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = elements.tabButtons.length - 1;
      else return;

      event.preventDefault();
      const target = elements.tabButtons[next];
      activateTab(elements, target.dataset.tab as TabKey);
      target.focus();
    });
  }
}

function computeAndRenderMAC(elements: UIElements, state: AppState): void {
  if (!syncPlaygroundKey(elements, state)) return;
  const result = computeMACResult(elements.messageInput.value, state.key);
  state.reservedMessageBytes = playgroundBytes(elements);
  state.macResult = result;
  syncPlaygroundKey(elements, state);
  renderTagDisplays(elements, result.tag);
  setVerificationEnabled(elements, true);
  setStatus(elements.verifyOriginalStatus, 'Ready to verify', 'pending');
  setStatus(elements.verifyMessageStatus, 'Ready to verify', 'pending');
  setStatus(elements.verifyTagStatus, 'Ready to verify', 'pending');
  updateTamperedMessagePreview(elements);
}

function wireInteractions(elements: UIElements, state: AppState): void {
  let clipboardWrite: Promise<void> | undefined;

  function copyInOrder(...args: Parameters<typeof copyText>): void {
    // The key and tag controls write to the same clipboard.
    const write = clipboardWrite ? clipboardWrite.then(() => copyText(...args)) : copyText(...args);
    clipboardWrite = write;
    void write.then(() => {
      if (clipboardWrite === write) clipboardWrite = undefined;
    });
  }

  elements.generateKeyButton.addEventListener('click', () => {
    let freshKey: Uint8Array;
    try {
      freshKey = generateKey();
    } catch {
      elements.messageStatus.textContent = 'A new key could not be generated. The previous key is still shown. Try Generate New Key again.';
      return;
    }
    state.key = freshKey;
    state.reservedMessageBytes = null;
    state.keyUsedInReuseExercise = false;
    state.reusePairOne = null;
    state.reusePairTwo = null;
    state.recoveredKey = null;
    renderKey(elements, state.key);
    clearComputedOutputs(elements, state);
    resetReuseSection(elements);
  });

  elements.copyKeyButton.addEventListener('click', () => {
    const key = state.key;
    copyInOrder(bytesToHex(key), elements.copyKeyStatus, 'Key', () => state.key === key);
  });

  elements.copyTagButton.addEventListener('click', () => {
    const result = state.macResult;
    if (!result) return;
    copyInOrder(result.tagHex, elements.copyTagStatus, 'Tag', () => state.macResult === result);
  });

  elements.messageInput.addEventListener('input', () => {
    clearComputedOutputs(elements, state);
  });

  elements.computeMacButton.addEventListener('click', () => {
    computeAndRenderMAC(elements, state);
  });

  elements.verifyOriginalButton.addEventListener('click', () => {
    if (!state.macResult) {
      return;
    }

    const isValid = verifyMAC(state.macResult.message, state.macResult.tag, state.key);
    setStatus(elements.verifyOriginalStatus, isValid ? 'VALID' : 'INVALID', isValid ? 'valid' : 'invalid');
  });

  elements.verifyMessageButton.addEventListener('click', () => {
    if (!state.macResult) {
      return;
    }

    const tampered = tamperMessage(state.macResult.message);
    const isValid = verifyMAC(tampered, state.macResult.tag, state.key);
    setStatus(elements.verifyMessageStatus, isValid ? 'VALID' : 'INVALID', isValid ? 'valid' : 'invalid');
  });

  elements.verifyTagButton.addEventListener('click', () => {
    if (!state.macResult) {
      return;
    }

    const alteredTag = tamperTag(state.macResult.tag);
    const isValid = verifyMAC(state.macResult.message, alteredTag, state.key);
    // Re-render the tampered tag with byte index 8 animating its recolor as it flips,
    // so the color channel (not just the outline) shows the change landing.
    elements.tamperedTagDisplay.innerHTML = renderTagCells(alteredTag, 8, true);
    setStatus(elements.verifyTagStatus, isValid ? 'VALID' : 'INVALID', isValid ? 'valid' : 'invalid');
  });

  elements.showMathButton.addEventListener('click', () => {
    if (!syncPlaygroundKey(elements, state)) return;
    const message = elements.messageInput.value;
    const steps = computeSteps(message, state.key);
    // The stepper evaluates the same keyed accumulator as the MAC.
    state.reservedMessageBytes = playgroundBytes(elements);
    syncPlaygroundKey(elements, state);
    const totalBlocks = Math.ceil(utf8ByteLength(message) / SINGLE_BLOCK_MAX_BYTES);
    renderMathRows(elements, steps, state.key, totalBlocks);
  });

  // Editing any reuse/forge message invalidates a prior forgery and refreshes
  // the length note. The learner must re-run step 1 after changing the signed pair.
  const onReuseInputChanged = () => {
    state.reusePairOne = null;
    state.reusePairTwo = null;
    state.recoveredKey = null;
    elements.forgeButton.disabled = true;
    elements.reuseWarningBanner.hidden = true;
    elements.reuseTagOne.textContent = 'Awaiting tag';
    elements.reuseTagTwo.textContent = 'Awaiting tag';
    renderForgeEmpty(elements);
    updateReuseLengthNote(elements);
  };
  elements.reuseMessageOne.addEventListener('input', onReuseInputChanged);
  elements.reuseMessageTwo.addEventListener('input', onReuseInputChanged);
  elements.forgeMessageInput.addEventListener('input', () => {
    // Changing only the forged message doesn't invalidate the captured pairs, so
    // Forge stays live off THOSE — not off state.recoveredKey, which is only
    // populated after a forgery has already run and so used to disable the
    // button for anyone who typed their own message before ever forging.
    const fits = updateReuseLengthNote(elements);
    const hasPairs = state.reusePairOne !== null && state.reusePairTwo !== null;
    elements.forgeButton.disabled = !hasPairs || !fits;

    if (hasPairs) {
      // The previous forgery described a different message: clear it AND its
      // "key broken" verdict rather than leaving them over the new message.
      renderForgeEmpty(elements);
      elements.reuseWarningBanner.hidden = true;
      setStatus(
        elements.forgeStatus,
        fits ? 'Ready — click Forge Tag' : 'Shorten the forged message to one 16-byte block',
        'pending',
      );
    }
  });

  // STEP 1: the sender signs both messages under ONE key. Store the public
  // (block integer, tag integer) pairs the attacker will work from.
  elements.computeReuseButton.addEventListener('click', () => {
    state.keyUsedInReuseExercise = true;
    clearComputedOutputs(elements, state);
    const messageOne = elements.reuseMessageOne.value;
    const messageTwo = elements.reuseMessageTwo.value;
    const resultOne = computeMACResult(messageOne, state.key);
    const resultTwo = computeMACResult(messageTwo, state.key);

    elements.reuseTagOne.textContent = resultOne.tagHex;
    elements.reuseTagTwo.textContent = resultTwo.tagHex;

    const allSingleBlock = updateReuseLengthNote(elements);
    state.reusePairOne = null;
    state.reusePairTwo = null;
    state.recoveredKey = null;
    renderForgeEmpty(elements);
    elements.reuseWarningBanner.hidden = true;

    if (!allSingleBlock) {
      elements.forgeButton.disabled = true;
      return;
    }

    state.reusePairOne = {
      message: messageOne,
      blockInteger: singleBlockInteger(messageOne),
      tagInteger: tagBytesToInteger(resultOne.tag),
    };
    state.reusePairTwo = {
      message: messageTwo,
      blockInteger: singleBlockInteger(messageTwo),
      tagInteger: tagBytesToInteger(resultTwo.tag),
    };
    // Ready to forge once the learner has a forge message (also single-block).
    elements.forgeButton.disabled = utf8ByteLength(elements.forgeMessageInput.value) > SINGLE_BLOCK_MAX_BYTES;
    setStatus(elements.forgeStatus, 'Sender signed both. Now forge a third.', 'pending');
  });

  // STEP 2 + 3: attacker recovers (r, s) from the two pairs and forges a tag
  // for a NEW message, then we verify that forged tag against the real key.
  elements.forgeButton.addEventListener('click', () => {
    if (!state.reusePairOne || !state.reusePairTwo) {
      return;
    }
    const forgeMessage = elements.forgeMessageInput.value;
    if (utf8ByteLength(forgeMessage) > SINGLE_BLOCK_MAX_BYTES) {
      return;
    }

    const candidates = recoverKeyCandidates(
      state.reusePairOne.blockInteger,
      state.reusePairOne.tagInteger,
      state.reusePairTwo.blockInteger,
      state.reusePairTwo.tagInteger,
    );
    // Only a single surviving candidate is a recovered key. Several candidates
    // all reproduce the two captured tags, so the attacker cannot tell which is
    // the sender's — saying otherwise would be a forgery this demo can't back up.
    const recovered = selectUniqueCandidate(candidates);
    state.recoveredKey = recovered;

    if (!recovered) {
      // Clear the tag/status FIRST: renderForgeEmpty also resets this panel to
      // its generic placeholder, so writing the explanation before it would
      // wipe the explanation out and leave the learner with no stated reason.
      renderForgeEmpty(elements);
      elements.forgeRecovered.innerHTML =
        candidates.length === 0
          ? '<p class="attack-solve-empty">The two messages are identical, so they give the same equation — pick two different messages to recover the key.</p>'
          : `<p class="attack-solve-empty">Ambiguous: <strong>${candidates.length}</strong> different keys all reproduce these two tags, so the attacker cannot tell which one the sender used. Two pairs pin down (r, s) only when the messages are far enough apart; these differ by too little. Change a byte other than the last one, or change a message's length, and re-run step 1. (A real attacker would just capture a third tag.)</p>`;
      setStatus(
        elements.forgeStatus,
        candidates.length === 0
          ? 'Need two different messages'
          : `Key not pinned down — ${candidates.length} candidates fit`,
        'invalid',
      );
      elements.reuseWarningBanner.hidden = true;
      return;
    }

    // Show the stolen secrets (shortened) so the recovery is visible, not asserted.
    const rHex = recovered.r.toString(16).toUpperCase().padStart(32, '0');
    const sHex = recovered.s.toString(16).toUpperCase().padStart(32, '0');
    elements.forgeRecovered.innerHTML = `
      <p class="attack-solve-line"><span class="attack-solve-key">r</span> <span class="mono-inline mono-hex attack-solve-val">${shortHex(rHex)}</span></p>
      <p class="attack-solve-line"><span class="attack-solve-key">s</span> <span class="mono-inline mono-hex attack-solve-val">${shortHex(sHex)}</span></p>
      <p class="attack-solve-caption">Recovered from the two tags by algebra — the attacker never saw the key.</p>
    `;

    const forgedTag = forgeTag(recovered, forgeMessage);
    // The moment of truth: does the REAL key accept this forged tag?
    const accepted = verifyMAC(forgeMessage, forgedTag, state.key);
    elements.forgeTagDisplay.innerHTML = renderTagCells(forgedTag);
    elements.forgeTagHex.textContent = bytesToHex(forgedTag);

    if (accepted) {
      setStatus(elements.forgeStatus, 'VALID — forged tag accepted by the real key', 'valid');
      elements.reuseWarningBanner.hidden = false;
    } else {
      // Should never happen for single-block inputs; fail honestly if it does.
      setStatus(elements.forgeStatus, 'Forgery did not verify', 'invalid');
      elements.reuseWarningBanner.hidden = true;
    }
  });

  wireTabs(elements);
  activateTab(elements, 'what');
}

export function mountApp(target: HTMLDivElement): void {
  target.innerHTML = createTemplate();

  const elements = collectElements(target);
  const state: AppState = {
    key: generateKey(),
    macResult: null,
    reservedMessageBytes: null,
    keyUsedInReuseExercise: false,
    reusePairOne: null,
    reusePairTwo: null,
    recoveredKey: null,
  };

  elements.messageInput.value = DEFAULT_MESSAGE;
  elements.reuseMessageOne.value = DEFAULT_REUSE_MESSAGE_ONE;
  elements.reuseMessageTwo.value = DEFAULT_REUSE_MESSAGE_TWO;
  elements.forgeMessageInput.value = DEFAULT_FORGE_MESSAGE;

  renderKey(elements, state.key);
  clearComputedOutputs(elements, state);
  resetReuseSection(elements);
  wireInteractions(elements, state);
}
