(function () {
  'use strict';

  var state = { files: [], busy: false };

  function $(id) { return document.getElementById(id); }

  function formatSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1024 / 1024).toFixed(2) + ' MB';
  }

  function setStatus(text, kind) {
    var el = $('status');
    el.textContent = text || '';
    el.className = 'status' + (kind ? ' ' + kind : '');
  }

  function setBusy(busy) {    state.busy = busy;
    ['btn-encrypt', 'btn-decrypt', 'btn-encrypt-text', 'btn-decrypt-text', 'btn-clear']
      .forEach(function (id) { $(id).disabled = busy; });
    document.body.style.cursor = busy ? 'progress' : '';
  }

  function useTextFormat() {
    var checked = document.querySelector('input[name="format"]:checked');
    return !!checked && checked.value === 'text';
  }

  function validatePasswords(encrypting) {
    var p1 = $('pw1').value;
    var p2 = $('pw2').value;
    if (!p1 || !p2) {
      setStatus('两把密钥都必须填写。', 'error');
      return null;
    }
    if (encrypting) {
      if (p1.length < 6 || p2.length < 6) {
        setStatus('每把密钥至少 6 位。', 'error');
        return null;
      }
      if (p1 !== $('pw1-confirm').value) {
        setStatus('密钥 1 与确认框不一致。', 'error');
        return null;
      }
    }
    return { p1: p1, p2: p2 };
  }

  // ---------- file list ----------

  function renderFiles() {
    var list = $('filelist');
    list.innerHTML = '';
    state.files.forEach(function (file, index) {
      var li = document.createElement('li');
      var name = document.createElement('span');
      name.className = 'name';
      name.textContent = file.name;
      var size = document.createElement('span');
      size.className = 'size';
      size.textContent = formatSize(file.size);
      var rm = document.createElement('button');
      rm.className = 'rm';
      rm.textContent = '移除';
      rm.onclick = function () {
        state.files.splice(index, 1);
    renderFiles();
      };
      li.appendChild(name);
      li.appendChild(size);
      li.appendChild(rm);
      list.appendChild(li);
    });
    $('filelist-wrap').style.display = state.files.length ? 'block' : 'none';
    if (state.files.length) {
      setStatus('已选择 ' + state.files.length + ' 个文件。');
    }
  }

  function addFiles(fileList) {
    for (var i = 0; i < fileList.length; i++) {
      state.files.push(fileList[i]);
    }
    renderFiles();
  }

  // ---------- download ----------

  function downloadBlob(name, bytesOrBlob) {
    var blob = bytesOrBlob instanceof Blob ? bytesOrBlob : new Blob([bytesOrBlob]);
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }

  function downloadAll(items) {
    if (!items.length) return;
    if (items.length === 1) {
      downloadBlob(items[0].name, items[0].bytes);
      return;
    }
    var zip = makeZip(items);
    var stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
    downloadBlob('加密结果-' + stamp + '.zip', zip);
  }

  // ---------- minimal ZIP (store only) ----------

  var crcTable = (function () {
    var table = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) {
        c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[n] = c >>> 0;
    }
    return table;
  })();

  function crc32(bytes) {
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) {
      crc = (crc >>> 8) ^ crcTable[(crc ^ bytes[i]) & 0xFF];
    }
    return (crc ^ 0xFFFFFFFF) >>> 0;
  }

  function makeZip(items) {
    var now = new Date();
    var dosTime = (now.getHours() << 11) | (now.getMinutes() << 5) | Math.floor(now.getSeconds() / 2);
    var dosDate = ((now.getFullYear() - 1980) << 9) | ((now.getMonth() + 1) << 5) | now.getDate();

    var enc = new TextEncoder();
    var local = [];
    var central = [];
    var offset = 0;

    items.forEach(function (item) {
      var nameBytes = enc.encode(item.name);
      var data = item.bytes;
      var crc = crc32(data);

      var localHeader = new Uint8Array(30 + nameBytes.length);
      var lv = new DataView(localHeader.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true);
      lv.setUint16(10, dosTime, true);
      lv.setUint16(12, dosDate, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, data.length, true);
      lv.setUint32(22, data.length, true);
      lv.setUint16(26, nameBytes.length, true);
      lv.setUint16(28, 0, true);
      localHeader.set(nameBytes, 30);

      var centralHeader = new Uint8Array(46 + nameBytes.length);
      var cv = new DataView(centralHeader.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, dosTime, true);
      cv.setUint16(14, dosDate, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      centralHeader.set(nameBytes, 46);

      local.push(localHeader, data);
      central.push(centralHeader);
      offset += localHeader.length + data.length;
    });

    var centralSize = central.reduce(function (sum, part) { return sum + part.length; }, 0);

    var end = new Uint8Array(22);
    var ev = new DataView(end.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, items.length, true);
    ev.setUint16(10, items.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);

    return new Blob(local.concat(central, [end]).map(function (part) {
      return part instanceof Blob ? part : new Blob([part]);
    }));
  }

  // ---------- actions ----------

  async function encryptFiles() {
    if (state.busy) return;
    var pw = validatePasswords(true);
    if (!pw) return;
    if (!state.files.length) {
      setStatus('请先添加文件。', 'error');
      return;
    }

    setBusy(true);
    try {
      var stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');

      if (useTextFormat()) {
        var items = [];
        for (var i = 0; i < state.files.length; i++) {
          var item = state.files[i];
          setStatus('正在读取 ' + (i + 1) + '/' + state.files.length + '：' + item.name);
          items.push({ name: item.name, data: new Uint8Array(await item.arrayBuffer()) });
        }
        setStatus('正在生成文本加密包…');
        var bundle = await ImageCryptCore.encryptBundle(items, pw.p1, pw.p2);
        downloadBlob('加密包-' + stamp + '.txt', bundle);
        setStatus('完成：' + items.length + ' 个文件已合并打包，' + formatSize(bundle.length) + '。', 'ok');
        return;
      }

      var outputs = [];
      for (var j = 0; j < state.files.length; j++) {
        var file = state.files[j];
        setStatus('正在加密 ' + (j + 1) + '/' + state.files.length + '：' + file.name);
        var buffer = new Uint8Array(await file.arrayBuffer());
        var encrypted = await ImageCryptCore.encrypt(buffer, file.name, pw.p1, pw.p2);
        outputs.push({ name: file.name + '.dshimg', bytes: encrypted });
      }
      downloadAll(outputs);
      var total = outputs.reduce(function (s, o) { return s + o.bytes.length; }, 0);
      setStatus('完成：' + outputs.length + ' 个文件，共 ' + formatSize(total) + '。', 'ok');
    } catch (err) {
      setStatus('加密失败：' + (err && err.message ? err.message : err), 'error');
    } finally {
      setBusy(false);
    }
  }

  async function decryptFiles() {
    if (state.busy) return;
    var pw = validatePasswords(false);
    if (!pw) return;
    if (!state.files.length) {
      setStatus('请先添加加密文件。', 'error');
      return;
    }

    setBusy(true);
    var outputs = [];
    try {
      for (var i = 0; i < state.files.length; i++) {
        var file = state.files[i];
        setStatus('正在解密 ' + (i + 1) + '/' + state.files.length + '：' + file.name);
        var buffer = new Uint8Array(await file.arrayBuffer());
        if (ImageCryptCore.looksLikeBundle(buffer)) {
          var entries = await ImageCryptCore.decryptBundle(buffer, pw.p1, pw.p2);
          for (var k = 0; k < entries.length; k++) {
            outputs.push({ name: entries[k].name || 'decrypted.bin', bytes: entries[k].data });
          }
        } else {
          var result = await ImageCryptCore.decrypt(buffer, pw.p1, pw.p2);
          outputs.push({ name: result.name || 'decrypted.bin', bytes: result.data });
        }
      }
      downloadAll(outputs);
      setStatus('完成：解出 ' + outputs.length + ' 个文件。', 'ok');
    } catch (err) {
      setStatus('解密失败：' + (err && err.message ? err.message : err), 'error');
    } finally {
      setBusy(false);
    }
  }

  async function encryptText() {
    if (state.busy) return;
    var pw = validatePasswords(true);
    if (!pw) return;
    var text = $('text').value;
    if (!text.length) {
      setStatus('文本框为空。', 'error');
      return;
    }

    setBusy(true);
    try {
      var stamp = new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-');
      var bytes = new TextEncoder().encode(text);
      if (useTextFormat()) {
        var bundle = await ImageCryptCore.encryptBundle([{ name: '文本-' + stamp + '.txt', data: bytes }], pw.p1, pw.p2);
        downloadBlob('文本-' + stamp + '.txt', bundle);
      } else {
        var encrypted = await ImageCryptCore.encrypt(bytes, '文本-' + stamp + '.txt', pw.p1, pw.p2);
        downloadBlob('文本-' + stamp + '.dshtxt', encrypted);
      }
      setStatus('文本已加密并开始下载。', 'ok');
    } catch (err) {
      setStatus('加密失败：' + (err && err.message ? err.message : err), 'error');
    } finally {
      setBusy(false);
    }
  }

  function decryptTextFile(file) {
    if (state.busy) return;
    var pw = validatePasswords(false);
    if (!pw) return;

    setBusy(true);
    file.arrayBuffer().then(function (buffer) {
      var bytes = new Uint8Array(buffer);
      if (ImageCryptCore.looksLikeBundle(bytes)) {
        return ImageCryptCore.decryptBundle(bytes, pw.p1, pw.p2).then(function (entries) {
          if (entries.length !== 1) {
            throw new Error('文本包里有 ' + entries.length + ' 个条目，请到「文件」标签页整包解密。');
          }
          return { data: entries[0].data };
        });
      }
      return ImageCryptCore.decrypt(bytes, pw.p1, pw.p2);
    }).then(function (result) {
      var text;
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(result.data);
      } catch (e) {
        throw new Error('解密成功，但内容不是文本（可能是图片或二进制文件），请到「文件」标签页解密。');
      }
      $('text').value = text;
      setStatus('已解密到文本框（' + text.length + ' 个字符）。', 'ok');
    }).catch(function (err) {
      setStatus('解密失败：' + (err && err.message ? err.message : err), 'error');
    }).then(function () {
      setBusy(false);
    });
  }

  // ---------- wiring ----------

  function switchTab(name) {
    var filesTab = name === 'files';
    $('tab-files').classList.toggle('active', filesTab);
    $('tab-text').classList.toggle('active', !filesTab);
    $('panel-files').style.display = filesTab ? 'block' : 'none';
    $('panel-text').style.display = filesTab ? 'none' : 'block';
  }

  function watchCapsLock() {
    var hint = $('caps-hint');
    var inputs = [$('pw1'), $('pw1-confirm'), $('pw2')];
    function update(e) {
      if (!e.getModifierState) return;
      hint.style.display = e.getModifierState('CapsLock') ? 'block' : 'none';
    }
    inputs.forEach(function (el) {
      el.addEventListener('keydown', update);
      el.addEventListener('keyup', update);
      el.addEventListener('blur', function () { hint.style.display = 'none'; });
    });
  }

  function init() {
    $('tab-files').onclick = function () { switchTab('files'); };
    $('tab-text').onclick = function () { switchTab('text'); };

    var drop = $('drop');
    var input = $('file-input');
    drop.onclick = function () { input.click(); };
    input.onchange = function () {
      addFiles(input.files);
      input.value = '';
    };

    ['dragenter', 'dragover'].forEach(function (type) {
      drop.addEventListener(type, function (e) {
        e.preventDefault();
        drop.classList.add('hover');
      });
    });
    ['dragleave', 'drop'].forEach(function (type) {
      drop.addEventListener(type, function (e) {
        e.preventDefault();
        drop.classList.remove('hover');
      });
    });
    drop.addEventListener('drop', function (e) {
      if (e.dataTransfer && e.dataTransfer.files) addFiles(e.dataTransfer.files);
    });

    $('btn-clear').onclick = function () {
      state.files = [];
    renderFiles();
      setStatus('');
    };
    $('btn-encrypt').onclick = encryptFiles;
    $('btn-decrypt').onclick = decryptFiles;
    $('btn-encrypt-text').onclick = encryptText;
    $('btn-decrypt-text').onclick = function () { $('text-input').click(); };
    $('text-input').onchange = function () {
      if (this.files && this.files[0]) decryptTextFile(this.files[0]);
      this.value = '';
    };

    $('pw2').addEventListener('input', function () {});
    $('show').onchange = function () {
      var type = this.checked ? 'text' : 'password';
      $('pw1').type = type;
      $('pw1-confirm').type = type;
      $('pw2').type = type;
    };
    renderFiles();
    switchTab('files');
    watchCapsLock();
    if (!window.crypto || !window.crypto.subtle) {
      setStatus('当前环境不支持 Web Crypto（请用 https 或 localhost 打开）。', 'error');
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
