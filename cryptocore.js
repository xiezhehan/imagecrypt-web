/*
 * ImageCrypt web core —— 与桌面版 v5 容器格式完全一致。
 *
 *   容器: magic "DSHTWIN5" | ver 5 | flags | iter(4) | saltLen(1) salt(16)
 *         | nameLen(1) name | plainSize(4) | mac(16) | ciphertext
 *
 *   密钥: secret = b64(SHA256(pw1)) + ":" + b64(SHA256(pw2))
 *         PBKDF2-SHA256(secret, salt, 300000, 80)
 *           -> aesKey(32) | macKey(32) | iv(16)
 *
 *   加密: Deflate(可选) -> AES-256-CBC(PKCS7) -> HMAC-SHA256 截断 128 位
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ImageCryptCore = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAGIC = 'DSHTWIN5';
  var VERSION = 5;
  var ITERATIONS = 300000;
  var SALT_SIZE = 16;
  var MAC_SIZE = 16;

  var encoder = new TextEncoder();
  var decoder = new TextDecoder('utf-8');

  function utf8(str) { return encoder.encode(str); }
  function fromUtf8(bytes) { return decoder.decode(bytes); }

  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  function toBase64(bytes) {
    var chunk = 0x8000;
    var parts = [];
    for (var i = 0; i < bytes.length; i += chunk) {
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + chunk)));
    }
    return btoa(parts.join(''));
  }

  function fromBase64(text) {
    var raw = atob(text);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }

  function randomBytes(count) {
    var out = new Uint8Array(count);
    crypto.getRandomValues(out);
    return out;
  }

  async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  }

  async function pbkdf2(secret, salt, iterations, length) {
    var baseKey = await crypto.subtle.importKey('raw', utf8(secret), 'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: salt, iterations: iterations, hash: 'SHA-256' },
      baseKey,
      length * 8
    );
    return new Uint8Array(bits);
  }

  async function hmacSha256(keyBytes, data) {
    var key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', key, data));
  }

  async function aesCbcEncrypt(data, keyBytes, iv) {
    var key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false, ['encrypt']);
    return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: iv }, key, data));
  }

  async function aesCbcDecrypt(data, keyBytes, iv) {
    var key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false, ['decrypt']);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: iv }, key, data));
  }

  async function deflateRaw(bytes) {
    if (typeof CompressionStream === 'undefined') return null;
    try {
      var stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'));
      return new Uint8Array(await new Response(stream).arrayBuffer());
    } catch (e) {
      return null;
    }
  }

  async function inflateRaw(bytes) {
    if (typeof DecompressionStream === 'undefined') {
      throw new Error('当前浏览器不支持解压（DecompressionStream），请换 Chrome/Edge/Firefox/Safari 新版本。');
    }
    var stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  async function deriveKeys(salt, password1, password2) {
    if (!password1 || !password2) {
      throw new Error('两把密钥都必须填写。');
    }
    var h1 = await sha256(utf8(password1));
    var h2 = await sha256(utf8(password2));
    var secret = toBase64(h1) + ':' + toBase64(h2);
    var material = await pbkdf2(secret, salt, ITERATIONS, 80);
    return {
      aesKey: material.slice(0, 32),
      macKey: material.slice(32, 64),
      iv: material.slice(64, 80)
    };
  }

  async function encrypt(plain, name, password1, password2) {
    var nameBytes = utf8(name || 'content.bin');
    if (nameBytes.length > 255) throw new Error('文件名过长（最多 255 字节）。');

    var salt = randomBytes(SALT_SIZE);
    var keys = await deriveKeys(salt, password1, password2);

    var compressed = await deflateRaw(plain);
    var useCompressed = !!compressed && compressed.length < plain.length;
    var payload = useCompressed ? compressed : plain;
    var flags = useCompressed ? 1 : 0;

    var cipher = await aesCbcEncrypt(payload, keys.aesKey, keys.iv);

    var header = new Uint8Array(8 + 1 + 1 + 4 + 1 + SALT_SIZE + 1 + nameBytes.length + 4);
    var view = new DataView(header.buffer);
    var offset = 0;
    for (var i = 0; i < MAGIC.length; i++) header[offset++] = MAGIC.charCodeAt(i);
    header[offset++] = VERSION;
    header[offset++] = flags;
    view.setInt32(offset, ITERATIONS, true); offset += 4;
    header[offset++] = SALT_SIZE;
    header.set(salt, offset); offset += SALT_SIZE;
    header[offset++] = nameBytes.length;
    header.set(nameBytes, offset); offset += nameBytes.length;
    view.setInt32(offset, plain.length, true); offset += 4;

    var macFull = await hmacSha256(keys.macKey, concat(header, cipher));
    var mac = macFull.slice(0, MAC_SIZE);

    var out = new Uint8Array(header.length + MAC_SIZE + cipher.length);
    out.set(header, 0);
    out.set(mac, header.length);
    out.set(cipher, header.length + MAC_SIZE);
    return out;
  }

  async function decrypt(data, password1, password2) {
    if (!data || data.length < 8 + 1 + 1 + 4 + 1 + SALT_SIZE + 1 + 4 + MAC_SIZE) {
      throw new Error('文件太小，不是有效的加密文件。');
    }

    var text = '';
    for (var i = 0; i < MAGIC.length; i++) text += String.fromCharCode(data[i]);
    if (text !== MAGIC) throw new Error('文件头不匹配，不是本工具生成的文件。');

    var view = new DataView(data.buffer, data.byteOffset, data.byteLength);
    var offset = MAGIC.length;
    var version = data[offset++];
    if (version !== VERSION) throw new Error('不支持的文件版本：' + version);

    var flags = data[offset++];
    var iterations = view.getInt32(offset, true); offset += 4;
    var saltLen = data[offset++];
    if (saltLen !== SALT_SIZE) throw new Error('salt 长度异常。');
    var salt = data.slice(offset, offset + SALT_SIZE); offset += SALT_SIZE;
    var nameLen = data[offset++];
    if (offset + nameLen + 4 + MAC_SIZE > data.length) throw new Error('文件头长度异常。');
    var name = fromUtf8(data.slice(offset, offset + nameLen)); offset += nameLen;
    var plainSize = view.getInt32(offset, true); offset += 4;

    var header = data.slice(0, offset);
    var mac = data.slice(offset, offset + MAC_SIZE);
    var cipher = data.slice(offset + MAC_SIZE);

    var keys = await deriveKeys(salt, password1, password2);
    var expected = (await hmacSha256(keys.macKey, concat(header, cipher))).slice(0, MAC_SIZE);

    var diff = 0;
    for (var j = 0; j < MAC_SIZE; j++) diff |= mac[j] ^ expected[j];
    if (diff !== 0) throw new Error('两个密钥不正确，或文件已被篡改。');

    var payload = await aesCbcDecrypt(cipher, keys.aesKey, keys.iv);
    if (flags & 1) payload = await inflateRaw(payload);
    if (payload.length !== plainSize) throw new Error('解密后长度与文件头不一致。');

    return { name: name, data: payload };
  }

  // ---------- text bundle (DSHIMG-TXT/4, same as the desktop build) ----------

  function looksLikeBundle(bytes) {
    var head = '';
    var n = Math.min(bytes.length, 11);
    for (var i = 0; i < n; i++) head += String.fromCharCode(bytes[i]);
    return head.indexOf('DSHIMG-TXT') === 0;
  }

  function u64le(value) {
    var out = new Uint8Array(8);
    new DataView(out.buffer).setBigUint64(0, BigInt(value), true);
    return out;
  }

  function wrap76(text) {
    var lines = [];
    for (var i = 0; i < text.length; i += 76) lines.push(text.slice(i, i + 76));
    return lines;
  }

  async function encryptBundle(items, password1, password2) {
    var salt = randomBytes(SALT_SIZE);
    var keys = await deriveKeys(salt, password1, password2);

    var lines = [];
    lines.push('DSHIMG-TXT/4');
    lines.push('count: ' + items.length);
    lines.push('iter: ' + ITERATIONS);
    lines.push('salt: ' + toBase64(salt));

    for (var i = 0; i < items.length; i++) {
      var item = items[i];
      var nameBytes = utf8(item.name);
      if (nameBytes.length > 65535) throw new Error('文件名过长。');

      var compressed = await deflateRaw(item.data);
      var useCompressed = !!compressed && compressed.length < item.data.length;
      var payload = useCompressed ? compressed : item.data;
      var flags = useCompressed ? 1 : 0;

      var iv = randomBytes(16);
      var aad = concat(concat(concat(nameBytes, new Uint8Array([flags])), u64le(item.data.length)), iv);
      var cipher = await aesCbcEncrypt(payload, keys.aesKey, iv);
      var mac = (await hmacSha256(keys.macKey, concat(aad, cipher))).slice(0, MAC_SIZE);

      lines.push('');
      lines.push('[ENTRY]');
      lines.push('name: ' + toBase64(nameBytes));
      lines.push('size: ' + item.data.length);
      lines.push('flags: ' + flags);
      lines.push('iv: ' + toBase64(iv));
      lines.push('mac: ' + toBase64(mac));
      lines.push('data:');
      Array.prototype.push.apply(lines, wrap76(toBase64(cipher)));
    }

    return utf8(lines.join('\n'));
  }

  async function decryptBundle(bytes, password1, password2) {
    var lines = fromUtf8(bytes).split(/\r?\n/);
    if (!lines.length || lines[0].trim() !== 'DSHIMG-TXT/4') {
      throw new Error('不是 v4 文本加密包（旧版文本包请用桌面版解密）。');
    }

    var entries = [];
    var iterations = ITERATIONS;
    var salt = null;
    var current = null;
    var inData = false;

    for (var i = 1; i < lines.length; i++) {
      var line = lines[i].trim();
      if (line === '[ENTRY]') {
        if (current) entries.push(current);
        current = { dataLines: [] };
        inData = false;
        continue;
      }
      if (!current) {
        if (line.indexOf('iter: ') === 0) iterations = parseInt(line.slice(6), 10);
        else if (line.indexOf('salt: ') === 0) salt = fromBase64(line.slice(6));
        continue;
      }
      if (inData) { if (line.length) current.dataLines.push(line); continue; }
      if (line === 'data:') { inData = true; continue; }
      if (line.indexOf('name: ') === 0) current.name = line.slice(6);
      else if (line.indexOf('size: ') === 0) current.size = parseInt(line.slice(6), 10);
      else if (line.indexOf('flags: ') === 0) current.flags = parseInt(line.slice(7), 10);
      else if (line.indexOf('iv: ') === 0) current.iv = line.slice(4);
      else if (line.indexOf('mac: ') === 0) current.mac = line.slice(5);
    }
    if (current) entries.push(current);
    if (!salt) throw new Error('文本包缺少 salt。');

    var keys = await deriveKeys(salt, password1, password2);

    var out = [];
    for (var k = 0; k < entries.length; k++) {
      var e = entries[k];
      var nameBytes = fromBase64(e.name);
      var iv = fromBase64(e.iv);
      var mac = fromBase64(e.mac);
      var cipher = fromBase64(e.dataLines.join(''));
      var aad = concat(concat(concat(nameBytes, new Uint8Array([e.flags])), u64le(e.size)), iv);
      var expected = (await hmacSha256(keys.macKey, concat(aad, cipher))).slice(0, MAC_SIZE);

      var diff = 0;
      for (var j = 0; j < MAC_SIZE; j++) diff |= mac[j] ^ expected[j];
      if (diff !== 0) throw new Error('两个密钥不正确，或内容已被篡改。');

      var payload = await aesCbcDecrypt(cipher, keys.aesKey, iv);
      if (e.flags & 1) payload = await inflateRaw(payload);
      if (payload.length !== e.size) throw new Error('解密后长度与条目声明不一致。');
      out.push({ name: fromUtf8(nameBytes), data: payload });
    }
    return out;
  }

  return {
    magic: MAGIC,
    version: VERSION,
    iterations: ITERATIONS,
    encrypt: encrypt,
    decrypt: decrypt,
    looksLikeBundle: looksLikeBundle,
    encryptBundle: encryptBundle,
    decryptBundle: decryptBundle,
    toBase64: toBase64,
    fromBase64: fromBase64
  };
});
