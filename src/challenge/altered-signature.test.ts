import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { afterEach, describe, expect, it, vi } from 'vitest';

/** Made with the cryptography package (OpenSSL), exact integer arithmetic and published vectors. */
import fixture from '../../python/fixtures/altered-signature.json';
import { L, fromLE, toLE, verify } from '../crypto/ed25519';
import {
  INFO_LIMIT,
  SIGNATURE_LENGTH,
  SIGN_LIMIT,
  SIGN_MESSAGE_LIMIT,
  createAlteredSignatureChallenge,
  evaluateAlteredSignature,
  explainAlteredSignature,
  freshMessage,
  newSigner,
  type Answer,
  type GameState,
  type Signer,
} from './altered-signature';

const fromHex = (hex: string): Uint8Array => Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16));
const toHex = (bytes: Uint8Array): string => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const base64url = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');
const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

const KEY = fromHex(fixture.public_key);
const MESSAGE = fromHex(fixture.message);
const GENUINE = fromHex(fixture.signature);
const OTHER_MESSAGE = fromHex(fixture.other_message);
const OTHER_SIGNATURE = fromHex(fixture.other_signature);
/** The fixture's game: one signed message and its one signature. */
const STATE: GameState = { publicKey: KEY, signedMessages: [MESSAGE], handedOut: [GENUINE] };
const row = (name: string): Answer => {
  const found = fixture.answers.find((entry) => entry.name === name)!;
  return { message: fromHex(found.message), signature: fromHex(found.signature) };
};

/** The key holder of the fixture, through WebCrypto, from the seed that OpenSSL used. */
async function fixtureSigner(seed = fixture.seed, publicKey = fixture.public_key): Promise<Signer> {
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: 'OKP', crv: 'Ed25519', d: base64url(fromHex(seed)), x: base64url(fromHex(publicKey)) },
    { name: 'Ed25519' },
    false,
    ['sign'],
  );
  return {
    publicKey: fromHex(publicKey),
    sign: async (message) => new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, key, new Uint8Array(message))),
  };
}

interface Info { public_key: Uint8Array; message: Uint8Array; signature: Uint8Array }
const info = async (game: StudentGame<Answer>): Promise<Info> => await game.oracles.info([]) as unknown as Info;
const fixtureGame = async (): Promise<StudentGame<Answer>> =>
  createAlteredSignatureChallenge({ signer: await fixtureSigner(), message: MESSAGE });

/** The same R, with S replaced by `change(S)`. */
const withS = (signature: Uint8Array, change: (s: bigint) => bigint): Uint8Array =>
  Uint8Array.from([...signature.subarray(0, 32), ...toLE(change(fromLE(signature.subarray(32))))]);

/** The solution: keep the message and R, add L to S. */
async function solve(game: StudentGame<Answer>, add = L): Promise<Answer> {
  const given = await info(game);
  return { message: given.message, signature: withS(given.signature, (s) => s + add) };
}

const play = async (game: StudentGame<Answer>, answer: Answer) =>
  game.finish(game.parseResult({ message: answer.message, tag: answer.signature }));

const conditions = async (answer: Answer, state: GameState = STATE): Promise<unknown> => {
  const { signedMessage, newSignature, rangeOffAccepts, rangeOnRejects, won } = await evaluateAlteredSignature(answer, state);
  return { signedMessage, newSignature, rangeOffAccepts, rangeOnRejects, won };
};
const ALL = { signedMessage: true, newSignature: true, rangeOffAccepts: true, rangeOnRejects: true, won: true };

afterEach(() => { vi.restoreAllMocks(); });

describe('altered-signature Challenge', () => {
  it('pins the limits and gives out the public key, the message and its signature', async () => {
    expect([INFO_LIMIT, SIGN_LIMIT, SIGN_MESSAGE_LIMIT, SIGNATURE_LENGTH]).toEqual([8, 3, 256, 64]);
    const game = await fixtureGame();
    expect(Object.keys(game.oracles)).toEqual(['info', 'sign']);
    const given = await info(game);
    expect(Object.keys(given)).toEqual(['public_key', 'message', 'signature']);
    expect(toHex(given.public_key)).toBe(fixture.public_key);
    expect(text(given.message)).toBe(fixture.message_text);
    expect(toHex(given.signature)).toBe(fixture.signature);
    expect(JSON.stringify(Object.values(given).map(toHex))).not.toContain(fixture.seed);
  });

  it('signs as RFC 8032 section 7.1 and OpenSSL do', async () => {
    for (const vector of fixture.rfc8032) {
      const signer = await fixtureSigner(vector.seed, vector.public_key);
      expect(toHex(await signer.sign(fromHex(vector.message))), vector.name).toBe(vector.signature);
    }
    const game = await fixtureGame();
    expect(toHex((await info(game)).signature)).toBe(fixture.signature);
    expect(toHex(await game.oracles.sign(OTHER_MESSAGE) as Uint8Array)).toBe(fixture.other_signature);
  });

  it('judges the computed answers and the published vectors as the fixture requires', async () => {
    for (const entry of fixture.answers) {
      expect(await conditions(row(entry.name)), entry.name).toEqual({
        signedMessage: entry.signed_message,
        newSignature: entry.new_signature,
        rangeOffAccepts: entry.range_off_accepts,
        rangeOnRejects: entry.range_on_rejects,
        won: entry.won,
      });
    }
    const valid = fixture.wycheproof.find((vector) => vector.tcId === 3)!;
    const wycheproof: GameState = { publicKey: fromHex(valid.public_key), signedMessages: [fromHex(valid.message)], handedOut: [fromHex(valid.signature)] };
    for (const vector of fixture.wycheproof) {
      const answer = { message: fromHex(vector.message), signature: fromHex(vector.signature) };
      const result = await evaluateAlteredSignature(answer, wycheproof);
      expect([result.rangeOffAccepts, !result.rangeOnRejects], `tcId ${vector.tcId}`).toEqual([vector.range_off_accepts, vector.range_on_accepts]);
      expect(result.won, `tcId ${vector.tcId}`).toBe(vector.tcId >= 63 && vector.tcId <= 66);
    }
  });

  it('is won in every fresh game by S + L, and never by S + 1 or by the signature it was given', async () => {
    for (let trial = 0; trial < 4; trial += 1) {
      const game = await createAlteredSignatureChallenge();
      expect(await play(game, await solve(game))).toMatchObject({ won: true, title: 'Changed signature accepted' });

      const control = await createAlteredSignatureChallenge();
      expect(await play(control, await solve(control, 1n)))
        .toMatchObject({ won: false, title: 'The verifier with the range rule off rejected it' });

      const starter = await createAlteredSignatureChallenge();
      const given = await info(starter);
      expect(await play(starter, { message: given.message, signature: given.signature }))
        .toMatchObject({ won: false, title: 'This signature came from the game' });
    }
  }, 30_000);

  it('makes a new key and a new message for every game', async () => {
    const [first, second] = [await newSigner(), await newSigner()];
    expect(toHex(first.publicKey)).not.toBe(toHex(second.publicKey));
    const message = freshMessage();
    const signature = await first.sign(message);
    expect((await verify(first.publicKey, message, signature, true)).accepted).toBe(true);
    expect((await verify(second.publicKey, message, signature, false)).accepted).toBe(false);

    const messages = Array.from({ length: 300 }, () => text(freshMessage()));
    expect(new Set(messages).size).toBe(300);
    for (const line of messages) expect(line).toMatch(/^Pay [1-9]\d{0,4} coins to user-[0-9a-f]{8}$/);
    expect(new Set(messages.map((line) => line.split(' ')[1])).size).toBeGreaterThan(200);
    expect(new Set(messages.map((line) => line.split('-')[1])).size).toBeGreaterThan(200);
    expect(Math.max(...messages.map((line) => Number(line.split(' ')[1])))).toBeGreaterThan(256);
    // The smallest and the largest random bytes give the smallest and the largest amount.
    for (const [byte, line] of [[0, 'Pay 1 coins to user-00000000'], [255, 'Pay 65536 coins to user-ffffffff']] as const) {
      vi.spyOn(crypto, 'getRandomValues').mockImplementation((array) => { (array as unknown as Uint8Array).fill(byte); return array; });
      expect(text(freshMessage())).toBe(line);
      vi.restoreAllMocks();
    }

    // A changed signature from one game names the wrong message and key in the next game.
    const games = [await createAlteredSignatureChallenge(), await createAlteredSignatureChallenge()];
    const [one, two] = await Promise.all(games.map(info));
    expect(toHex(one.public_key)).not.toBe(toHex(two.public_key));
    expect(text(one.message)).not.toBe(text(two.message));
    expect(await play(games[1]!, await solve(games[0]!))).toMatchObject({ won: false, title: 'This message was never signed' });
  }, 30_000);

  it('keeps the private key inside the browser, and says what to do when the browser has no Ed25519', async () => {
    const generateKey = vi.spyOn(crypto.subtle, 'generateKey');
    const signer = await newSigner();
    expect(Object.keys(signer)).toEqual(['publicKey', 'sign']);
    expect(generateKey).toHaveBeenCalledTimes(1);
    expect(generateKey.mock.calls[0]!.slice(0, 2)).toEqual([{ name: 'Ed25519' }, false]);
    const pair = await generateKey.mock.results[0]!.value as CryptoKeyPair;
    await expect(crypto.subtle.exportKey('jwk', pair.privateKey)).rejects.toThrow();
    generateKey.mockRejectedValue(new DOMException('Unrecognized name.', 'NotSupportedError'));
    await expect(createAlteredSignatureChallenge()).rejects.toThrow('This browser cannot make Ed25519 keys. Update your browser, or download the Python kit');
  });

  it('needs a signed message, new bytes, a yes with the range rule off and a no with it on, each on its own', async () => {
    const altered = row('S + L');
    expect(await conditions(altered)).toEqual(ALL);
    // The other message was signed by the same key, but not in this game.
    expect(await conditions(row('the other message with its own S + L'))).toEqual({ ...ALL, signedMessage: false, won: false });
    // A game that had handed out these very bytes.
    expect(await conditions(altered, { ...STATE, handedOut: [GENUINE, altered.signature] })).toEqual({ ...ALL, newSignature: false, won: false });
    expect(await conditions(row('S + 2^253'))).toEqual({ ...ALL, rangeOffAccepts: false, won: false });
    // A second valid signature with another nonce needs the private key; both verifiers accept it.
    expect(await conditions(row('a second valid signature with another nonce'))).toEqual({ ...ALL, rangeOnRejects: false, won: false });
    // Messages and signatures are compared byte for byte, whole.
    expect(await conditions({ message: MESSAGE.slice(0, -1), signature: altered.signature })).toMatchObject({ signedMessage: false });
    expect(await conditions({ message: Uint8Array.from([...MESSAGE, 46]), signature: altered.signature })).toMatchObject({ signedMessage: false });
    expect(await conditions(altered, { ...STATE, handedOut: [GENUINE, altered.signature.slice(0, 63)] })).toMatchObject({ newSignature: true });
  }, 30_000);

  it('never gives a win to an answer without the idea', async () => {
    const flips = [32, 40, 50, 63].flatMap((position) => [0, 7].map((bit) => {
      const signature = GENUINE.slice();
      signature[position]! ^= 1 << bit;
      return signature;
    }));
    const tries: Answer[] = [
      ...fixture.answers.filter((entry) => !entry.won).map((entry) => row(entry.name)),
      ...flips.map((signature) => ({ message: MESSAGE, signature })),
      { message: MESSAGE, signature: new Uint8Array(64).fill(255) },
      { message: MESSAGE, signature: withS(GENUINE, () => 0n) },
      { message: GENUINE, signature: withS(GENUINE, (s) => s + L) },
      ...Array.from({ length: 10 }, () => ({ message: MESSAGE, signature: crypto.getRandomValues(new Uint8Array(64)) })),
      ...Array.from({ length: 10 }, () => ({ message: MESSAGE, signature: Uint8Array.from([...GENUINE.subarray(0, 32), ...crypto.getRandomValues(new Uint8Array(32))]) })),
    ];
    for (const answer of tries) expect((await evaluateAlteredSignature(answer, STATE)).won, toHex(answer.signature)).toBe(false);
  }, 60_000);

  it('counts every message it signed and every signature it handed out', async () => {
    const game = await fixtureGame();
    const first = await game.oracles.sign(OTHER_MESSAGE) as Uint8Array;
    const again = await game.oracles.sign(OTHER_MESSAGE) as Uint8Array;
    expect(toHex(again)).toBe(toHex(first));
    expect(await play(game, { message: OTHER_MESSAGE, signature: withS(OTHER_SIGNATURE, (s) => s + L) }))
      .toMatchObject({ won: true });

    const given = await fixtureGame();
    await given.oracles.sign(OTHER_MESSAGE);
    expect(await play(given, { message: OTHER_MESSAGE, signature: OTHER_SIGNATURE }))
      .toMatchObject({ won: false, title: 'This signature came from the game' });

    const empty = await fixtureGame();
    const signed = await empty.oracles.sign(new Uint8Array(0)) as Uint8Array;
    expect(await play(empty, { message: new Uint8Array(0), signature: withS(signed, (s) => s + 2n * L) })).toMatchObject({ won: true });
  }, 30_000);

  it('names the first thing that went wrong in plain words', async () => {
    const explain = async (answer: Answer, state: GameState = STATE): Promise<string> => {
      const { title, detail } = explainAlteredSignature(await evaluateAlteredSignature(answer, state));
      return `${title}: ${detail}`;
    };
    expect(await explain(row('S + L'))).toBe(
      'Changed signature accepted: The verifier with the range rule off accepted your new 64 bytes for the signed message. The verifier with the range rule on rejected the same bytes, because S is not smaller than L.',
    );
    expect(await explain(row('S + L for the other message'))).toMatch(/^This message was never signed: Return a message that the signer signed in this game, byte for byte\. A signature on a new message would be a forgery/);
    expect(await explain(row('the genuine signature'))).toMatch(/^This signature came from the game: The signer handed out these exact 64 bytes\./);
    expect(await explain(row('S + 1'))).toBe(
      'The verifier with the range rule off rejected it: The check [S]B = R + [k]A failed for these 64 bytes and this message.',
    );
    // 0x00 ... 0x02 encodes y = 2, which is the y of no point on the curve.
    const notAPoint = Uint8Array.from([2, ...new Uint8Array(31), ...GENUINE.subarray(32)]);
    expect((await verify(KEY, MESSAGE, notAPoint, false)).stage).toBe('R');
    expect(await explain({ message: MESSAGE, signature: notAPoint })).toBe(
      'The verifier with the range rule off rejected it: The first half, R, is not a point on the curve.',
    );
    expect(await explain(row('a second valid signature with another nonce'))).toMatch(/^Both verifiers accepted it: The verifier with the range rule on accepted the same 64 bytes, so S is already smaller than L/);
    expect(await explain(row('S + L'), { ...STATE, publicKey: notAPoint.subarray(0, 32) })).toMatch(/^The verifier with the range rule off rejected it: The verifier stopped early: Public-key decode/);
    vi.spyOn(crypto.subtle, 'digest').mockRejectedValue(new Error('no SHA-512'));
    expect(await explain(row('S + L'))).toBe(
      'The verifier with the range rule off rejected it: SHA-512 is not available in this browser, so nothing was checked.',
    );
  }, 30_000);

  it('stops the game on a wrong return type or length', async () => {
    const game = await fixtureGame();
    const good = row('S + L');
    expect(game.parseResult({ message: good.message, tag: good.signature })).toEqual(good);
    for (const wrong of [null, 7, 'text', good.signature, [good.message, good.signature], { message: good.message }, { message: 'Pay', tag: good.signature }, { message: good.message, tag: toHex(good.signature) }, { message: good.message, tag: good.signature, extra: 1 }, { signature: good.signature, tag: good.signature }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return two bytes values: return message, signature/);
    }
    for (const length of [0, 32, 63, 65]) {
      expect(() => game.parseResult({ message: good.message, tag: new Uint8Array(length) })).toThrow(`exactly 64 bytes, R and then S, but it has ${length} bytes.`);
    }
    expect(game.parseResult({ message: new Uint8Array(0), tag: new Uint8Array(64) }).message).toHaveLength(0);
  });

  it('stops the game on a wrong argument', async () => {
    for (const wrong of ['message', null, [1], new Uint8Array(0)]) {
      await expect((await fixtureGame()).oracles.info(wrong)).rejects.toThrow(/nothing between the parentheses/);
    }
    for (const wrong of [[], 5, 'hello', null, [new Uint8Array(1), new Uint8Array(1)], Array(4).fill(1), new Uint8Array(SIGN_MESSAGE_LIMIT + 1)]) {
      await expect((await fixtureGame()).oracles.sign(wrong)).rejects.toThrow(/one bytes value of at most 256 bytes/);
    }
    const longest = await fixtureGame();
    expect(await longest.oracles.sign(new Uint8Array(SIGN_MESSAGE_LIMIT))).toHaveLength(64);
    const ended = await fixtureGame();
    await expect(ended.oracles.sign('hello')).rejects.toThrow();
    await expect(ended.oracles.info([])).rejects.toThrow(/ended/);
    await expect(ended.finish(row('S + L'))).rejects.toThrow(/ended/);
  });

  it('stops the game after too many calls', async () => {
    const busy = await fixtureGame();
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info([])).rejects.toThrow(/at most 8 calls/);
    const greedy = await fixtureGame();
    for (let call = 0; call < SIGN_LIMIT; call += 1) await greedy.oracles.sign(MESSAGE);
    await expect(greedy.oracles.sign(MESSAGE)).rejects.toThrow(/Over budget: this game allows 3 oracle calls/);
  });

  it('records the messages, the returned signature and both decisions', async () => {
    const game = await fixtureGame();
    const answer = row('S + L');
    const outcome = await play(game, answer);
    expect(outcome.record).toEqual({
      public_key: fixture.public_key,
      message_from_info: fixture.message,
      returned_message: fixture.message,
      returned_signature: toHex(answer.signature),
      message_was_signed: true,
      signature_is_new: true,
      range_rule_off: 'accept',
      range_rule_off_reason: 'Group equation matched',
      range_rule_on: 'reject',
      range_rule_on_reason: 'S >= L',
    });
    const lost = await play(await fixtureGame(), row('a second valid signature with another nonce'));
    expect(lost.record).toMatchObject({ range_rule_off: 'accept', range_rule_on: 'accept', range_rule_on_reason: 'Group equation matched' });
    const other = await play(await fixtureGame(), row('S + L for the other message'));
    expect(other.record).toMatchObject({ returned_message: fixture.other_message, message_was_signed: false, range_rule_off: 'reject', range_rule_off_reason: 'Group equation mismatch' });
    const given = await play(await fixtureGame(), row('the genuine signature'));
    expect(given.record).toMatchObject({ signature_is_new: false, range_rule_on: 'accept' });
  }, 30_000);
});
