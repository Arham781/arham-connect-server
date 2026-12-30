async function refreshServerInfo() {
  try {
    const res = await fetch('/api/health');
    if (res.ok) {
      const data = await res.json();
      const peersEl = document.getElementById('onlinePeersStat');
      const statusEl = document.getElementById('serverStatusText');
      if (peersEl) peersEl.textContent = String(data.onlinePeers ?? 0);
      if (statusEl) statusEl.textContent = `Server Online (v${data.version}) • End-to-End Encrypted`;
    }
  } catch {
    // Static hosting fallback
  }

  try {
    const dlRes = await fetch('/api/download/info');
    if (dlRes.ok) {
      const dl = await dlRes.json();
      const verEl = document.getElementById('dlVersion');
      const sizeEl = document.getElementById('dlSize');
      const noteEl = document.getElementById('dlStatusNote');
      const btn = document.getElementById('downloadBtn');

      if (verEl) verEl.textContent = dl.version || '1.0.0';
      if (dl.available && dl.sizeBytes > 0) {
        const mb = (dl.sizeBytes / (1024 * 1024)).toFixed(1);
        if (sizeEl) sizeEl.textContent = `${mb} MB`;
        if (btn && dl.downloadUrl) btn.setAttribute('href', dl.downloadUrl);
        if (noteEl) noteEl.textContent = `Ready to download: ${dl.fileName}`;
      } else {
        if (sizeEl) sizeEl.textContent = 'Pending build / upload';
        if (noteEl) noteEl.textContent = 'Installer file is generated in /installer/Output by scripts/Build-All.ps1.';
      }
    }
  } catch {
    // Static hosting fallback
  }
}

refreshServerInfo();
setInterval(refreshServerInfo, 20000);
