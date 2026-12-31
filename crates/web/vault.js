{
  const open = () =>
    new Promise((ok, bad) => {
      const request = indexedDB.open("secrets", 1);
      request.onupgradeneeded = () => request.result.createObjectStore("vault");
      request.onsuccess = () => ok(request.result);
      request.onerror = () => bad(request.error);
    });
  const run = async (mode, work) => {
    const db = await open();
    try {
      return await new Promise((ok, bad) => {
        const tx = db.transaction("vault", mode);
        const request = work(tx.objectStore("vault"));
        tx.oncomplete = () => ok(request.result);
        tx.onerror = tx.onabort = () => bad(tx.error);
      });
    } finally {
      db.close();
    }
  };
  const name = "AES-GCM";
  globalThis.vault = {
    async save(plain) {
      const key = await crypto.subtle.generateKey({ name, length: 256 }, false, ["encrypt", "decrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = await crypto.subtle.encrypt({ name, iv }, key, plain);
      plain.fill(0);
      await run("readwrite", (store) => store.put({ key, iv, data }, "session"));
      return true;
    },
    async load() {
      const entry = await run("readonly", (store) => store.get("session"));
      if (!entry) return null;
      return new Uint8Array(await crypto.subtle.decrypt({ name, iv: entry.iv }, entry.key, entry.data));
    },
    async clear() {
      await run("readwrite", (store) => store.clear());
      return true;
    },
  };
}
