import 'crypto-lab-hidden-bit/experiments/style.css';
import { addNativeKitNotice } from './native-kit-notice';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import reusedKeySolution from '../python/solutions/reused_key.py?raw';
import reusedKeyStarter from '../python/starters/reused_key.py?raw';
import {
  INFO_LIMIT,
  MESSAGE_MAX_BYTES,
  TAG_BYTES,
  createReusedKeyChallenge,
  type Forgery,
} from './challenge/reused-key-forgery.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return { message: new Uint8Array(1), tag: new Uint8Array(16) }; }';

const COUNTS_AS_WON = 'Success is the share of fresh games you won. A game counts as won when the receiver accepts your tag for a message that the sender did not sign.';
const REUSED_KEY_SUCCESS = `${COUNTS_AS_WON} The result is about this lab’s sender, which signs two messages with one key on purpose. It does not say that Poly1305 is broken when every key is used for only one message.`;
const ONE_TIME_SUCCESS = `${COUNTS_AS_WON} In this exercise the sender uses a new key for each message, so no program should win. The expected result is 0%.`;

const INPUT_HINT = `Return two values, the message first: return message, tag. The message must be text (UTF-8) of 1 to ${MESSAGE_MAX_BYTES} bytes, and the tag must be exactly ${TAG_BYTES} bytes.`;

const API_HINT = `def forge(oracle) -> tuple[bytes, bytes]. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "message_1", "tag_1", "message_2" and "tag_2". All four are bytes. Return your new message, then its ${TAG_BYTES}-byte tag.`;

const BUDGET = `Calling oracle.info() is free, up to ${INFO_LIMIT} times per game. You get one answer per game.`;

const RFC = 'https://doi.org/10.17487/RFC8439';
const POLY1305_SPEC = { href: RFC, label: 'RFC 8439, section 2.5: the Poly1305 algorithm, with clamping and an example' };
const NONCE_RULE = { href: RFC, label: 'RFC 8439, section 4: what happens when a nonce, and so the one-time key, is repeated' };
const POLY1305_PAPER = { href: 'https://doi.org/10.1007/11502760_3', label: 'Bernstein: The Poly1305-AES message-authentication code' };

export const reusedKey: StudentExercise<Forgery> = {
  id: 'poly1305-reused-key',
  label: 'Forge a tag after a key was used twice',
  description: 'The sender signed two different short messages with the same 32-byte Poly1305 key.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: REUSED_KEY_SUCCESS },
  card: {
    construction:
      `Poly1305, run by this lab’s own code. The first 16 bytes of the key, read little-endian (lowest byte first), give the number r. Clamping then sets 22 fixed bits of r to 0. The last 16 bytes give the number s. A message of 1 to ${MESSAGE_MAX_BYTES} bytes is one block: add one byte 01 at its end and read the result little-endian to get the number c. The tag is ((c·r) mod p + s) mod 2¹²⁸, with p = 2¹³⁰ − 5.`,
    game:
      'You receive the two messages and their two tags, and nothing else. Return a new message of your own and the tag that the receiver will accept for it.',
    budget: BUDGET,
    predict:
      'The last step of the tag, mod 2¹²⁸, throws information away. Before you run anything, decide how often a program would win if it ignored that step: never, sometimes or always.',
    notes: [
      'The starter already has make_tag, which makes the tag for somebody who knows r and s. So your task is to find r and s. In Python, you divide by x modulo P when you multiply by pow(x, -1, P).',
    ],
    links: [POLY1305_SPEC, NONCE_RULE],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedKeyStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedKeySolution,
    title: 'Subtract the tags, try nine values, keep the clamped r',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Both tags contain the same s, so subtracting them cancels s and leaves (c₁ − c₂)·r modulo p. But the last step, mod 2¹²⁸, removed 2¹²⁸ between 0 and 4 times from each tag. So the difference can be wrong by −4 to 4 times 2¹²⁸, and there are nine values of r to try. The real r is clamped, and in this game none of the other eight values has that form. When you know r, one tag gives you s. Then you can compute the tag of any new message. A program that ignores the last step tries only one of the nine values. It wins 11 of 48 games on average, about 23%. When each message has its own key, the two tags contain different values of s, and nothing cancels.',
  },
  createGame: () => createReusedKeyChallenge('reused-key'),
};

export const oneTimeKeys: StudentExercise<Forgery> = {
  id: 'poly1305-one-time-keys',
  label: 'Run the same attack against one-time keys',
  description: 'The same sender and the same kind of messages, but now each message is signed with its own new key.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'forgery', explanation: ONE_TIME_SUCCESS },
  card: {
    construction:
      'The same Poly1305 code as in the first exercise. The sender makes a new random 32-byte key for each message, so each message has its own r and its own s.',
    game:
      'You receive the same kind of values as in the first exercise. The receiver checks your answer with the key of message 1. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, decide how often your program from the first exercise will win here.',
    links: [POLY1305_SPEC, POLY1305_PAPER],
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedKeyStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedKeySolution,
    title: 'The same program, against one-time keys',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Here the two tags contain two different values of s, so subtracting them does not cancel anything. None of the nine values has the form of a clamped r, except by rare chance. The program prints that no r fits and returns 16 zero bytes. No other program has a real chance here. Whatever new message and tag it returns, the receiver accepts them for at most 8 of the 2¹⁰⁶ possible values of r. That is a chance of at most 1 in 2¹⁰³ per game.',
  },
  createGame: () => createReusedKeyChallenge('one-time-keys'),
};

export function mountPoly1305Challenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  const workspace = mountStudentWorkspace(panel, {
    exercises: [reusedKey, oneTimeKeys],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Forge a Poly1305 tag that the receiver accepts, using two messages that were signed with one reused key.',
    intro:
      'In Section C, the page uses two tags to find the secret numbers r and s, and then forges a third tag for you. Here you write that attack yourself in Python and measure how often it works. Your program sees only what an attacker sees: two messages and their two tags. In the second exercise the sender uses a new key for each message, and the same program should fail.',
    rules:
      `Every game makes new random 32-byte keys and two new messages, such as “Pay Alice $10” and “Pay Bob $20”, and signs both. You win a game when two things are true: your message is different from both signed messages, and the receiver accepts your ${TAG_BYTES}-byte tag for it. The receiver is this lab’s own Poly1305 verifier and always uses the key of message 1. An exception, a wrong return type, a wrong length or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with new keys and new messages. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the receiver decided. The keys are never shown to your program. After a lost game with a reused key, the result shows the real r and s of that game, so that you can compare them with yours.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect each exercise to be won.',
        'Run the starter without changing it. Explain why the receiver refuses tag 1 for a different message.',
        'Write both tags as equations and subtract them. Say which part cancels, and which part the last step, mod 2¹²⁸, has hidden. Then write the forgery and compare your measured success with your prediction.',
        'Change your program so that it ignores the hidden part, and run 20 games three times. Compare your result with 11 of 48.',
        'Switch to one-time keys and run the program that won every game. Name the value that the two tags no longer share.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and two sentences that explain why one key must sign only one message.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'poly1305-mac-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'poly1305-mac-challenge.json',
  });
  addNativeKitNotice(panel);
  return workspace;
}
