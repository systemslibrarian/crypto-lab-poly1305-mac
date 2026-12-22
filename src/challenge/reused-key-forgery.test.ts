import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import fixtureText from '../../python/fixtures/reused-key-forgery.json?raw';
import { bytesToHex, computeMAC, verifyMAC } from '../mac.ts';
import {
  clampR,
  forgeTag,
  recoverKeyCandidates,
  singleBlockInteger,
  tagBytesToInteger,
} from '../poly-math.ts';
import {
  AMOUNTS,
  INFO_LIMIT,
  MESSAGE_MAX_BYTES,
  PAYEES,
  TAG_BYTES,
  createReusedKeyChallenge,
  evaluateForgery,
  explainForgery,
  freshMessages,
  readForgery,
  signPair,
  type Forgery,
  type KeyUse,
  type SignOptions,
} from './reused-key-forgery.ts';

interface FixedGame {
  key: string;
  r_hex: string;
  s_hex: string;
  tag_1: string;
  tag_2: string;
  new_tag: string;
  tag_without_the_lost_multiples: string;
}

/** Published examples of RFC 8439, and tags made with the OpenSSL command line. */
const fixture = JSON.parse(fixtureText) as {
  rfc8439_2_5_2: { key: string; message: string; clamped_r_hex: string; tag: string };
  rfc8439_one_block: { name: string; key: string; data: string; tag: string }[];
  message_1: string;
  message_2: string;
  new_message: string;
  game_a: FixedGame;
  game_b: FixedGame;
  second_one_time_key: { key: string; tag_2: string };
};

const bytes = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
const hex = (value: Uint8Array): string => bytesToHex(value).toLowerCase();
const text = (value: Uint8Array): string => new TextDecoder().decode(value);
const encode = (value: string): Uint8Array => new TextEncoder().encode(value);

const NEW = fixture.new_message;
const KEY_A = bytes(fixture.game_a.key);
const KEY_B = bytes(fixture.game_b.key);
const SECOND_KEY = bytes(fixture.second_one_time_key.key);
const MESSAGES = [fixture.message_1, fixture.message_2] as const;
const REUSED: SignOptions = { keys: [KEY_A, KEY_A], messages: MESSAGES };
const ONE_TIME: SignOptions = { keys: [KEY_A, SECOND_KEY], messages: MESSAGES };
const KEY_USES: readonly KeyUse[] = ['reused-key', 'one-time-keys'];

type Info = Record<'message_1' | 'tag_1' | 'message_2' | 'tag_2', Uint8Array>;
const info = async (game: StudentGame<Forgery>): Promise<Info> => await game.oracles.info(null) as unknown as Info;

/** The page's runner hands a returned (message, tag) pair over as { message, tag }. */
const asSent = (message: Uint8Array, tag: Uint8Array): unknown => ({ message, tag });

/** The worked attack, written with the lab's own Section C code. The control does not subtract tag 2. */
function attack(given: Info, subtract = true): Uint8Array {
  const candidates = recoverKeyCandidates(
    singleBlockInteger(text(given.message_1)),
    tagBytesToInteger(given.tag_1),
    singleBlockInteger(text(given.message_2)),
    subtract ? tagBytesToInteger(given.tag_2) : 0n,
  );
  return candidates.length === 1 ? forgeTag(candidates[0]!, NEW) : new Uint8Array(TAG_BYTES);
}

/** The program that ignores the reduction modulo 2^128: it keeps only the case 0 of the nine. */
function shortAttack(given: Info): Uint8Array {
  const p = 2n ** 130n - 5n;
  const [c1, c2] = [singleBlockInteger(text(given.message_1)), singleBlockInteger(text(given.message_2))];
  const [t1, t2] = [tagBytesToInteger(given.tag_1), tagBytesToInteger(given.tag_2)];
  const mod = (value: bigint, by: bigint): bigint => ((value % by) + by) % by;
  let [a, b, x, y] = [mod(c1 - c2, p), p, 1n, 0n];
  while (b !== 0n) [a, b, x, y] = [b, a % b, y, x - (a / b) * y];
  const r = mod((t1 - t2) * x, p);
  return forgeTag({ r, s: mod(t1 - mod(c1 * r, p), 2n ** 128n) }, NEW);
}

async function play(keyUse: KeyUse, answer: (given: Info) => Uint8Array, options: SignOptions = {}) {
  const game = createReusedKeyChallenge(keyUse, options);
  const tag = answer(await info(game));
  return game.finish(game.parseResult(asSent(encode(NEW), tag)));
}

describe('Reused key forgery Challenge', () => {
  it('pins the free info calls, the lengths and exactly the public values info() discloses', async () => {
    expect([INFO_LIMIT, MESSAGE_MAX_BYTES, TAG_BYTES]).toEqual([8, 16, 16]);
    expect(PAYEES).toEqual(['Alice', 'Bob', 'Carol', 'Dave', 'Erin', 'Frank', 'Grace', 'Heidi']);
    expect(AMOUNTS).toEqual([10, 99]);
    const shown = async (keyUse: KeyUse, options: SignOptions): Promise<unknown> =>
      Object.fromEntries(Object.entries(await info(createReusedKeyChallenge(keyUse, options))).map(([name, value]) => [name, hex(value)]));
    const reused = await shown('reused-key', REUSED);
    const values = {
      message_1: hex(encode(fixture.message_1)),
      tag_1: fixture.game_a.tag_1,
      message_2: hex(encode(fixture.message_2)),
      tag_2: fixture.game_a.tag_2,
    };
    expect(reused).toEqual(values);
    expect(await shown('one-time-keys', ONE_TIME)).toEqual({ ...values, tag_2: fixture.second_one_time_key.tag_2 });
    // Every call within one game gives the same values.
    const game = createReusedKeyChallenge('reused-key');
    expect(await info(game)).toEqual(await info(game));
  });

  it('reproduces the OpenSSL and RFC 8439 values, and judges the fixture as they require', () => {
    const rfc = fixture.rfc8439_2_5_2;
    expect(hex(computeMAC(rfc.message, bytes(rfc.key)))).toBe(rfc.tag);
    expect(clampR(bytes(rfc.key).subarray(0, 16)).toString(16)).toBe(rfc.clamped_r_hex);
    // The lab signs text, so of the one-block vectors only #6 (bytes 02 00 ... 00) can be used here.
    const vector = fixture.rfc8439_one_block.find((row) => row.name.endsWith('#6'))!;
    expect(hex(computeMAC(text(bytes(vector.data)), bytes(vector.key)))).toBe(vector.tag);

    for (const [name, key] of [['game_a', KEY_A], ['game_b', KEY_B]] as const) {
      const pair = signPair('reused-key', { keys: [key, key], messages: MESSAGES });
      expect(pair.tags.map(hex)).toEqual([fixture[name].tag_1, fixture[name].tag_2]);
      expect(evaluateForgery({ message: NEW, tag: bytes(fixture[name].new_tag) }, pair).won).toBe(true);
    }
    expect(hex(signPair('one-time-keys', ONE_TIME).tags[1])).toBe(fixture.second_one_time_key.tag_2);
  });

  it('is won by the worked attack with a reused key, and never by the control or with one-time keys', async () => {
    for (let trial = 0; trial < 20; trial += 1) {
      expect(await play('reused-key', attack)).toMatchObject({ won: true, title: 'Forged tag accepted' });
      expect(await play('reused-key', (given) => attack(given, false))).toMatchObject({ won: false, title: 'The receiver refused this tag' });
      expect(await play('one-time-keys', attack)).toMatchObject({ won: false, title: 'The receiver refused this tag' });
      // The starter returns tag 1 for a different message.
      expect(await play('reused-key', (given) => given.tag_1)).toMatchObject({ won: false, title: 'The receiver refused this tag' });
    }
  });

  it('lets a program that ignores the reduction modulo 2^128 win 11 of 48 games', async () => {
    const only = (key: Uint8Array): SignOptions => ({ keys: [key, key], messages: MESSAGES });
    expect(hex(shortAttack(await info(createReusedKeyChallenge('reused-key', only(KEY_A)))))).toBe(fixture.game_a.tag_without_the_lost_multiples);
    expect((await play('reused-key', shortAttack, only(KEY_A))).won).toBe(false);
    expect((await play('reused-key', shortAttack, only(KEY_B))).won).toBe(true);
    let wins = 0;
    for (let trial = 0; trial < 960; trial += 1) wins += Number((await play('reused-key', shortAttack)).won);
    // Expected 960 * 11 / 48 = 220 wins, standard deviation 13. The range is six deviations wide on each side.
    expect(wins).toBeGreaterThanOrEqual(142);
    expect(wins).toBeLessThanOrEqual(298);
  });

  it('makes new keys and two new messages to two different people for every game', async () => {
    const pairs = KEY_USES.map((keyUse) => Array.from({ length: 30 }, () => signPair(keyUse)));
    const keys = pairs.map((group) => new Set(group.flatMap((pair) => pair.keys.map(hex))).size);
    // One key per game when it is reused, and two keys per game when every message has its own.
    expect(keys).toEqual([30, 60]);
    for (const group of pairs) {
      expect(new Set(group.map((pair) => pair.messages.join('|'))).size).toBeGreaterThan(25);
      for (const pair of group) {
        expect(pair.tags.map(hex)).toEqual(pair.messages.map((message, index) => hex(computeMAC(message, pair.keys[index as 0 | 1]))));
      }
    }
    const seen = new Set<string>();
    let differentAmounts = 0;
    const amounts = new Set<string>();
    for (let draw = 0; draw < 3000; draw += 1) {
      const parts = freshMessages().map((message) => /^Pay ([A-Z][a-z]+) \$([1-9][0-9])$/.exec(message)!);
      expect(parts[0]![1]).not.toBe(parts[1]![1]);
      differentAmounts += Number(parts[0]![2] !== parts[1]![2]);
      for (const [index, part] of parts.entries()) {
        seen.add(`${index} ${part[1]}`);
        amounts.add(`${index} ${part[2]}`);
      }
    }
    // Every name and every amount from 10 to 99 occurs in both places.
    expect(seen.size).toBe(2 * PAYEES.length);
    expect(amounts.size).toBe(2 * 90);
    // The two amounts are drawn separately: they are equal in only 1 of 90 pairs.
    expect(differentAmounts).toBeGreaterThan(2700);
    // An answer that won one game is refused in the next one.
    const first = createReusedKeyChallenge('reused-key');
    const tag = attack(await info(first));
    expect((await first.finish(first.parseResult(asSent(encode(NEW), tag)))).won).toBe(true);
    expect((await play('reused-key', () => tag)).won).toBe(false);
  });

  it('needs a new message and a tag that the receiver accepts, each on its own', () => {
    const pair = signPair('reused-key', REUSED);
    const tag = bytes(fixture.game_a.new_tag);
    const flip = (value: Uint8Array, index: number): Uint8Array => value.map((byte, at) => (at === index ? byte ^ 1 : byte));
    expect(evaluateForgery({ message: NEW, tag }, pair)).toEqual({ isNew: true, accepted: true, won: true });
    for (const index of [0, 1] as const) {
      expect(evaluateForgery({ message: pair.messages[index], tag: pair.tags[index] }, pair)).toEqual({ isNew: false, accepted: true, won: false });
    }
    for (const index of [0, 15]) {
      expect(evaluateForgery({ message: NEW, tag: flip(tag, index) }, pair)).toEqual({ isNew: true, accepted: false, won: false });
    }
    expect(evaluateForgery({ message: `${NEW} `, tag }, pair)).toEqual({ isNew: true, accepted: false, won: false });
  });

  it('checks the answer with the key of message 1, also when message 2 has its own key', () => {
    const pair = signPair('one-time-keys', ONE_TIME);
    expect(evaluateForgery({ message: NEW, tag: computeMAC(NEW, KEY_A) }, pair).won).toBe(true);
    expect(evaluateForgery({ message: NEW, tag: computeMAC(NEW, SECOND_KEY) }, pair)).toEqual({ isNew: true, accepted: false, won: false });
    expect(verifyMAC(NEW, computeMAC(NEW, SECOND_KEY), SECOND_KEY)).toBe(true);
  });

  it('says what happened in plain words', () => {
    const reused = signPair('reused-key', REUSED);
    const oneTime = signPair('one-time-keys', ONE_TIME);
    const explain = (answer: Forgery, pair = reused): string => {
      const { title, detail } = explainForgery(evaluateForgery(answer, pair), answer, pair);
      return `${title}: ${detail}`;
    };
    const { new_tag: right, tag_without_the_lost_multiples: wrong, r_hex: r, s_hex: s } = fixture.game_a;
    expect(explain({ message: NEW, tag: bytes(right) })).toBe('Forged tag accepted: The receiver accepted your tag for the message "Pay Mallory $99". The sender never signed this message.');
    expect(explain({ message: MESSAGES[1], tag: reused.tags[1] })).toBe('The sender already signed this message: A forgery needs a message that is different from message 1 and from message 2. Choose your own text and make a tag for it.');
    // A signed message with a wrong tag gets the same first reason.
    expect(explain({ message: MESSAGES[0], tag: bytes(wrong) })).toContain('The sender already signed this message');
    expect(explain({ message: NEW, tag: bytes(wrong) })).toBe(`The receiver refused this tag: The tag does not match your message under the reused key. In this game r was 0x${r} and s was 0x${s}. Compare them with the values that your program found.`);
    expect(explain({ message: NEW, tag: bytes(wrong) }, oneTime)).toBe('The receiver refused this tag: The tag does not match your message under the key of message 1. Message 2 was signed with a different key, so subtracting the two tags does not remove s.');
  });

  it('stops the game on a wrong return type, a wrong length, an argument to info() or too many calls', async () => {
    const message = encode(NEW);
    const tag = new Uint8Array(TAG_BYTES);
    expect(readForgery(asSent(message, tag))).toEqual({ message: NEW, tag });
    expect(() => readForgery(tag)).toThrow(/returned one bytes value.*return message, tag/);
    // A wrong shape gets the shape message itself, not a later message about one of the two values.
    for (const wrong of [null, undefined, 7, 'text', [message, tag], { text: message, tag }, { message, other: tag },
      { message, tag, extra: tag }, { message }]) {
      expect(() => readForgery(wrong)).toThrow(/^forge\(oracle\) must return two bytes values/);
    }
    expect(() => readForgery({ message: NEW, tag })).toThrow(/The message must be bytes/);
    expect(() => readForgery({ message: [...message], tag })).toThrow(/The message must be bytes/);
    expect(() => readForgery({ message, tag: 'x'.repeat(TAG_BYTES) })).toThrow(/The tag must be bytes/);
    for (const length of [0, 17, 64]) {
      expect(() => readForgery(asSent(new Uint8Array(length), tag))).toThrow(new RegExp(`1 to 16 bytes \\(one block\\), but it has ${length} bytes`));
    }
    for (const length of [0, 15, 17]) {
      expect(() => readForgery(asSent(message, new Uint8Array(length)))).toThrow(new RegExp(`tag must be exactly 16 bytes, but it has ${length} bytes`));
    }

    const game = createReusedKeyChallenge('reused-key');
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);
    const busy = createReusedKeyChallenge('reused-key');
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('refuses bytes that are not text and keeps every byte of a message that is text', () => {
    const tag = new Uint8Array(TAG_BYTES);
    for (const wrong of ['ff', 'eda080', 'c080', 'f4908080']) {
      expect(() => readForgery(asSent(bytes(wrong), tag))).toThrow(/must be text \(UTF-8\)/);
    }
    // A byte order mark at the start must stay, or the receiver would check a different message.
    for (const right of ['efbbbf6869', '00'.repeat(16), '436166c3a920f09f9490', '20']) {
      expect(hex(encode(readForgery(asSent(bytes(right), tag)).message))).toBe(right);
    }
  });

  it('records the receiver decision with the result', async () => {
    const game = createReusedKeyChallenge('reused-key', REUSED);
    const won = await game.finish(game.parseResult(asSent(encode(NEW), bytes(fixture.game_a.new_tag))));
    const record = {
      exercise: 'reused-key',
      message_1: MESSAGES[0],
      tag_1: fixture.game_a.tag_1,
      message_2: MESSAGES[1],
      tag_2: fixture.game_a.tag_2,
      returned_message: NEW,
      returned_tag: fixture.game_a.new_tag,
      message_is_new: true,
      receiver_decision: 'accept',
      receiver_key_r: `0x${fixture.game_a.r_hex}`,
      receiver_key_s: `0x${fixture.game_a.s_hex}`,
    };
    expect(won.record).toEqual(record);
    const careful = createReusedKeyChallenge('one-time-keys', ONE_TIME);
    const refused = await careful.finish(careful.parseResult(asSent(encode(MESSAGES[0]), new Uint8Array(TAG_BYTES))));
    expect(refused.record).toEqual({
      ...record,
      exercise: 'one-time-keys',
      tag_2: fixture.second_one_time_key.tag_2,
      returned_message: MESSAGES[0],
      returned_tag: '00'.repeat(16),
      message_is_new: false,
      receiver_decision: 'refuse',
    });
    // A signed pair is accepted by the receiver, and the game still does not count it as a win.
    const copied = createReusedKeyChallenge('reused-key', REUSED);
    const given = await info(copied);
    expect(await copied.finish(copied.parseResult(asSent(given.message_1, given.tag_1)))).toMatchObject({
      won: false,
      title: 'The sender already signed this message',
      record: { message_is_new: false, receiver_decision: 'accept' },
    });
  });
});
