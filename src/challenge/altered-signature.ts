/**
 * Challenge game: change the signature of a signed message so that the verifier with the range
 * rule off still accepts it.
 *
 * Every game makes a new Ed25519 key pair with WebCrypto and a new payment message, and signs
 * the message once. The student receives the public key, the message and its signature, and may
 * ask the signer for up to three more signatures. The answer is judged by this lab's one
 * verifier, `verify` in src/crypto/ed25519.ts, twice: with the range rule 0 <= S < L switched
 * off, as the switch at the top of the page does, and with it switched on. Nothing here
 * re-implements a verification rule.
 *
 * Why the attack works: [L]B is the zero point, so [S + L]B = [S]B. R, the key and the message
 * are unchanged, so k is unchanged and [S]B = R + [k]A still holds. Only the range rule sees
 * that S + L is too large (RFC 8032, sections 5.1.7 and 8.4).
 */

import {
  createBudgetedGame,
  hexString,
  type KitJudgement,
  type StudentGame,
} from 'crypto-lab-hidden-bit/experiments';

import { verify, type Verification } from '../crypto/ed25519';

/** `oracle.info()` is free; at most this many calls per game. */
export const INFO_LIMIT = 8;
/** `oracle.sign(message)` is counted; this is the whole budget of one game. */
export const SIGN_LIMIT = 3;
/** The longest message that `oracle.sign` accepts, in bytes. */
export const SIGN_MESSAGE_LIMIT = 256;
/** A signature is R (32 bytes) followed by S (32 bytes). */
export const SIGNATURE_LENGTH = 64;

/** The key holder of one game. The private key stays inside `sign`. */
export interface Signer {
  readonly publicKey: Uint8Array;
  readonly sign: (message: Uint8Array) => Promise<Uint8Array>;
}

/** What the game has signed and handed out so far. */
export interface GameState {
  readonly publicKey: Uint8Array;
  readonly signedMessages: readonly Uint8Array[];
  readonly handedOut: readonly Uint8Array[];
}

export interface Answer {
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
}

export interface AlteredSignatureEvaluation {
  /** The message is one that the signer signed in this game. */
  readonly signedMessage: boolean;
  /** The 64 bytes differ from every signature that the game handed out. */
  readonly newSignature: boolean;
  /** The lab's verifier with the range rule switched off accepted. */
  readonly rangeOffAccepts: boolean;
  /** The same verifier with the range rule switched on rejected the same bytes. */
  readonly rangeOnRejects: boolean;
  readonly won: boolean;
  readonly rangeOff: Verification;
  readonly rangeOn: Verification;
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, index) => byte === b[index]);

/** A new key pair. WebCrypto keeps the private key; it cannot be exported. */
export async function newSigner(): Promise<Signer> {
  let pair: CryptoKeyPair;
  try {
    pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']) as CryptoKeyPair;
  } catch {
    throw new Error('This browser cannot make Ed25519 keys. Update your browser, or download the Python kit and play the same game on your own computer.');
  }
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return {
    publicKey,
    sign: async (message) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, pair.privateKey, new Uint8Array(message))),
  };
}

/** A new payment message: an amount from 1 to 65536 and a user name with 8 hex digits. */
export function freshMessage(): Uint8Array {
  const random = crypto.getRandomValues(new Uint8Array(6));
  const amount = 1 + random[0] + 256 * random[1];
  return new TextEncoder().encode(`Pay ${amount} coins to user-${hexString(random.subarray(2))}`);
}

/** Run the lab's verifier twice on one answer and state each win condition separately. */
export async function evaluateAlteredSignature(answer: Answer, state: GameState): Promise<AlteredSignatureEvaluation> {
  const { message, signature } = answer;
  const signedMessage = state.signedMessages.some((signed) => sameBytes(signed, message));
  const newSignature = !state.handedOut.some((given) => sameBytes(given, signature));
  const rangeOff = await verify(state.publicKey, message, signature, false);
  const rangeOn = await verify(state.publicKey, message, signature, true);
  const rangeOffAccepts = rangeOff.accepted;
  const rangeOnRejects = !rangeOn.accepted;
  return {
    signedMessage,
    newSignature,
    rangeOffAccepts,
    rangeOnRejects,
    won: signedMessage && newSignature && rangeOffAccepts && rangeOnRejects,
    rangeOff,
    rangeOn,
  };
}

/** Why the verifier rejected, in plain words. */
function rejection(result: Verification): string {
  if (result.stage === 'R') return 'The first half, R, is not a point on the curve.';
  if (result.stage === 'hash') return 'SHA-512 is not available in this browser, so nothing was checked.';
  if (result.stage !== 'decision') return `The verifier stopped early: ${result.reason}.`;
  return 'The check [S]B = R + [k]A failed for these 64 bytes and this message.';
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainAlteredSignature(result: AlteredSignatureEvaluation): { readonly title: string; readonly detail: string } {
  if (!result.signedMessage) {
    return {
      title: 'This message was never signed',
      detail: 'Return a message that the signer signed in this game, byte for byte. A signature on a new message would be a forgery, and this exercise does not ask for one.',
    };
  }
  if (!result.newSignature) {
    return {
      title: 'This signature came from the game',
      detail: 'The signer handed out these exact 64 bytes. Return different bytes that the verifier with the range rule off still accepts for the same message.',
    };
  }
  if (!result.rangeOffAccepts) {
    return { title: 'The verifier with the range rule off rejected it', detail: rejection(result.rangeOff) };
  }
  if (!result.rangeOnRejects) {
    return {
      title: 'Both verifiers accepted it',
      detail: 'The verifier with the range rule on accepted the same 64 bytes, so S is already smaller than L and the missing rule played no part. Only the key holder can make a second signature like this.',
    };
  }
  return {
    title: 'Changed signature accepted',
    detail: 'The verifier with the range rule off accepted your new 64 bytes for the signed message. The verifier with the range rule on rejected the same bytes, because S is not smaller than L.',
  };
}

const PAIR = 'forge(oracle) must return two bytes values: return message, signature';

/** The answer arrives as {message, tag} when Python returns a pair of bytes. */
function readAnswer(raw: unknown): Answer {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array) throw new Error(`${PAIR}.`);
  const keys = Object.keys(raw);
  const { message, tag } = raw as { message?: unknown; tag?: unknown };
  if (keys.length !== 2 || !(message instanceof Uint8Array) || !(tag instanceof Uint8Array)) throw new Error(`${PAIR}.`);
  if (tag.length !== SIGNATURE_LENGTH) {
    throw new Error(`The signature must be exactly ${SIGNATURE_LENGTH} bytes, R and then S, but it has ${tag.length} bytes.`);
  }
  return { message, signature: tag };
}

function readMessage(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array) || raw.length > SIGN_MESSAGE_LIMIT) {
    throw new Error(`oracle.sign(message) needs one bytes value of at most ${SIGN_MESSAGE_LIMIT} bytes, for example oracle.sign(b"hello").`);
  }
  return raw;
}

export interface AlteredSignatureOptions {
  /** A fixed key holder for tests. Real games always make a new key pair. */
  readonly signer?: Signer;
  /** A fixed message for tests. Real games always write a new one. */
  readonly message?: Uint8Array;
}

/** One fresh game for the browser Challenge. */
export async function createAlteredSignatureChallenge(options: AlteredSignatureOptions = {}): Promise<StudentGame<Answer>> {
  const signer = options.signer ?? await newSigner();
  const message = (options.message ?? freshMessage()).slice();
  const signature = await signer.sign(message);
  const signedMessages: Uint8Array[] = [message];
  const handedOut: Uint8Array[] = [signature];

  return createBudgetedGame<Answer>({
    budget: SIGN_LIMIT,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument) {
          if (!Array.isArray(argument) || argument.length > 0) {
            throw new Error('Call oracle.info() with nothing between the parentheses.');
          }
          return { public_key: signer.publicKey.slice(), message: message.slice(), signature: signature.slice() };
        },
      },
      sign: {
        counted: true,
        async run(argument) {
          const chosen = readMessage(argument).slice();
          const signed = await signer.sign(chosen);
          signedMessages.push(chosen);
          handedOut.push(signed);
          return signed;
        },
      },
    },
    parseResult: readAnswer,
    async judge(answer): Promise<KitJudgement> {
      const result = await evaluateAlteredSignature(answer, { publicKey: signer.publicKey, signedMessages, handedOut });
      return {
        won: result.won,
        ...explainAlteredSignature(result),
        record: {
          public_key: hexString(signer.publicKey),
          message_from_info: hexString(message),
          returned_message: hexString(answer.message),
          returned_signature: hexString(answer.signature),
          message_was_signed: result.signedMessage,
          signature_is_new: result.newSignature,
          range_rule_off: result.rangeOffAccepts ? 'accept' : 'reject',
          range_rule_off_reason: result.rangeOff.reason,
          range_rule_on: result.rangeOnRejects ? 'reject' : 'accept',
          range_rule_on_reason: result.rangeOn.reason,
        },
      };
    },
  });
}
