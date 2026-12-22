/**
 * Challenge game: two short messages signed with Poly1305, then a forged tag for a third one.
 *
 * Every game makes new random keys and two new messages, and signs both messages with the lab's own
 * `computeMAC`. In the first exercise the sender breaks the one-time rule and uses one key for both
 * messages. In the second exercise each message has its own key. The student's program receives the
 * two messages and the two tags, and returns a new message and a tag. The answer is judged by the
 * lab's own `verifyMAC`, under the key of message 1. Nothing here re-implements Poly1305.
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { computeMAC, generateKey, verifyMAC } from '../mac.ts';
import { clampR, SINGLE_BLOCK_MAX_BYTES, tagBytesToInteger } from '../poly-math.ts';

/** How the sender used its keys: one key for both messages, or a new key for each message. */
export type KeyUse = 'reused-key' | 'one-time-keys';

/** `oracle.info()` is free and returns the same values every time within one game. */
export const INFO_LIMIT = 8;
/** A forged message fits in one Poly1305 block, as in Section C of the page. */
export const MESSAGE_MAX_BYTES = SINGLE_BLOCK_MAX_BYTES;
/** A Poly1305 tag. */
export const TAG_BYTES = 16;
/**
 * The names in the sender's messages. The two names in one game always differ. For every pair of
 * such messages, exactly one of the nine possible values of r has the form of a clamped r.
 */
export const PAYEES = ['Alice', 'Bob', 'Carol', 'Dave', 'Erin', 'Frank', 'Grace', 'Heidi'] as const;
/** Amounts are whole numbers of dollars, from the first to the last of these two. */
export const AMOUNTS = [10, 99] as const;

/** One game's secret keys and the public values made with them. */
export interface SignedPair {
  readonly keyUse: KeyUse;
  /** The key of message 1 and the key of message 2. In the first exercise both are the same key. */
  readonly keys: readonly [Uint8Array, Uint8Array];
  readonly messages: readonly [string, string];
  readonly tags: readonly [Uint8Array, Uint8Array];
}

export interface SignOptions {
  /** Fixed values for tests. Real games always draw new ones. */
  readonly keys?: readonly [Uint8Array, Uint8Array];
  readonly messages?: readonly [string, string];
}

/** A random whole number from 0 to limit - 1. */
function randomBelow(limit: number): number {
  return globalThis.crypto.getRandomValues(new Uint32Array(1))[0]! % limit;
}

/** Two new messages to two different people, such as "Pay Alice $10" and "Pay Bob $20". */
export function freshMessages(): [string, string] {
  const first = randomBelow(PAYEES.length);
  const second = (first + 1 + randomBelow(PAYEES.length - 1)) % PAYEES.length;
  const amount = (): number => AMOUNTS[0] + randomBelow(AMOUNTS[1] - AMOUNTS[0] + 1);
  return [`Pay ${PAYEES[first]} $${amount()}`, `Pay ${PAYEES[second]} $${amount()}`];
}

function freshKeys(keyUse: KeyUse): [Uint8Array, Uint8Array] {
  const first = generateKey();
  return [first, keyUse === 'reused-key' ? first : generateKey()];
}

/** The sender: sign two messages with the lab's own Poly1305. */
export function signPair(keyUse: KeyUse, options: SignOptions = {}): SignedPair {
  const keys = options.keys ?? freshKeys(keyUse);
  const messages = options.messages ?? freshMessages();
  return {
    keyUse,
    keys,
    messages,
    tags: [computeMAC(messages[0], keys[0]), computeMAC(messages[1], keys[1])],
  };
}

/** The student's answer: a message and the tag that should go with it. */
export interface Forgery {
  readonly message: string;
  readonly tag: Uint8Array;
}

export interface ForgeryEvaluation {
  /** The message is not one of the two that the sender signed. */
  readonly isNew: boolean;
  /** The lab's own verifyMAC accepted the message and the tag under the key of message 1. */
  readonly accepted: boolean;
  readonly won: boolean;
}

/** Hand the answer to the receiver and state each win condition separately. */
export function evaluateForgery(answer: Forgery, pair: SignedPair): ForgeryEvaluation {
  const isNew = !pair.messages.includes(answer.message);
  const accepted = verifyMAC(answer.message, answer.tag, pair.keys[0]);
  return { isNew, accepted, won: isNew && accepted };
}

/** The two halves of a key as numbers in hexadecimal, shown only after a game. */
export function keyNumbers(key: Uint8Array): { readonly r: string; readonly s: string } {
  return {
    r: `0x${clampR(key.subarray(0, 16)).toString(16)}`,
    s: `0x${tagBytesToInteger(key.subarray(16, 32)).toString(16)}`,
  };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainForgery(
  result: ForgeryEvaluation,
  answer: Forgery,
  pair: SignedPair,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Forged tag accepted',
      detail: `The receiver accepted your tag for the message ${JSON.stringify(answer.message)}. The sender never signed this message.`,
    };
  }
  if (!result.isNew) {
    return {
      title: 'The sender already signed this message',
      detail: 'A forgery needs a message that is different from message 1 and from message 2. Choose your own text and make a tag for it.',
    };
  }
  if (pair.keyUse === 'reused-key') {
    const { r, s } = keyNumbers(pair.keys[0]);
    return {
      title: 'The receiver refused this tag',
      detail: `The tag does not match your message under the reused key. In this game r was ${r} and s was ${s}. Compare them with the values that your program found.`,
    };
  }
  return {
    title: 'The receiver refused this tag',
    detail: 'The tag does not match your message under the key of message 1. Message 2 was signed with a different key, so subtracting the two tags does not remove s.',
  };
}

const SHAPE = `forge(oracle) must return two bytes values: the new message (1 to ${MESSAGE_MAX_BYTES} bytes), then its tag (${TAG_BYTES} bytes). End your function with: return message, tag`;

/** The message as text, or null when the bytes are not UTF-8 text. */
function asText(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** Read the answer strictly. Every refusal here ends the game as an error, never as a loss. */
export function readForgery(raw: unknown): Forgery {
  if (raw instanceof Uint8Array) {
    throw new Error(`forge(oracle) returned one bytes value. ${SHAPE}`);
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(SHAPE);
  }
  const names = Reflect.ownKeys(raw);
  if (names.length !== 2 || !names.includes('message') || !names.includes('tag')) {
    throw new Error(SHAPE);
  }
  const { message, tag } = raw as { message: unknown; tag: unknown };
  if (!(message instanceof Uint8Array)) throw new Error(`The message must be bytes. ${SHAPE}`);
  if (!(tag instanceof Uint8Array)) throw new Error(`The tag must be bytes. ${SHAPE}`);
  if (message.length < 1 || message.length > MESSAGE_MAX_BYTES) {
    throw new Error(`Wrong length: the message must have 1 to ${MESSAGE_MAX_BYTES} bytes (one block), but it has ${message.length} bytes.`);
  }
  if (tag.length !== TAG_BYTES) {
    throw new Error(`Wrong length: the tag must be exactly ${TAG_BYTES} bytes, but it has ${tag.length} bytes.`);
  }
  const text = asText(message);
  if (text === null) {
    throw new Error('The message must be text (UTF-8), because the receiver in this lab reads text. For example: b"Pay Mallory $99".');
  }
  return { message: text, tag };
}

/** What `oracle.info()` discloses: the two messages and the two tags, and nothing else. */
export function publicValues(pair: SignedPair): WireValue {
  const encoder = new TextEncoder();
  return {
    message_1: encoder.encode(pair.messages[0]),
    tag_1: pair.tags[0].slice(),
    message_2: encoder.encode(pair.messages[1]),
    tag_2: pair.tags[1].slice(),
  };
}

/** One fresh game for the browser Challenge. */
export function createReusedKeyChallenge(keyUse: KeyUse, options: SignOptions = {}): StudentGame<Forgery> {
  const pair = signPair(keyUse, options);
  return createBudgetedGame<Forgery>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return publicValues(pair);
        },
      },
    },
    parseResult: readForgery,
    judge(answer: Forgery): KitJudgement {
      const result = evaluateForgery(answer, pair);
      const { r, s } = keyNumbers(pair.keys[0]);
      return {
        won: result.won,
        ...explainForgery(result, answer, pair),
        record: {
          exercise: keyUse,
          message_1: pair.messages[0],
          tag_1: hexString(pair.tags[0]),
          message_2: pair.messages[1],
          tag_2: hexString(pair.tags[1]),
          returned_message: answer.message,
          returned_tag: hexString(answer.tag),
          message_is_new: result.isNew,
          receiver_decision: result.accepted ? 'accept' : 'refuse',
          receiver_key_r: r,
          receiver_key_s: s,
        },
      };
    },
  });
}
