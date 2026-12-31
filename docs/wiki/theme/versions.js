// The version menu and the banner on older versions. `scripts/wiki.py site` writes /versions.json; without it (a local
// build), the page has neither.
(() => {
  const bar = document.querySelector('#mdbook-menu-bar .right-buttons');
  if (!bar || location.protocol === 'file:') return;
  const here = location.pathname;

  const exists = url => fetch(url, {method: 'HEAD'}).then(r => r.ok, () => false);

  const show = data => {
    const versions = data.versions;
    const first = here.split('/')[1];
    const current = versions.some(v => v.version === first) ? first : data.newest;
    const base = first === current ? `/${current}/` : '/';
    const page = here.startsWith(base) ? here.slice(base.length) : '';
    const targets = new Map();
    // The same page in version v, or the index of v when the page does not exist there.
    const target = v => {
      if (!targets.has(v.version)) {
        targets.set(v.version, page === '' ? Promise.resolve(v.path)
          : exists(v.path + page).then(ok => ok ? v.path + page + location.hash : v.path + 'docs/wiki/index.html'));
      }
      return targets.get(v.version);
    };
    const label = v => v.version + (v.version === data.newest ? ' (newest)' : v.prerelease ? ' (pre-release)' : '');

    const menu = document.createElement('div');
    menu.className = 'version-menu';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'icon-button version-toggle';
    button.title = 'Change version';
    button.textContent = current + ' ▾';
    button.setAttribute('aria-label', `Version ${current}: change version`);
    button.setAttribute('aria-haspopup', 'true');
    button.setAttribute('aria-expanded', 'false');
    button.setAttribute('aria-controls', 'version-list');
    const list = document.createElement('ul');
    list.id = 'version-list';
    list.className = 'theme-popup version-popup';
    list.setAttribute('role', 'menu');
    list.setAttribute('aria-label', 'Versions');
    const items = versions.map(v => {
      const li = document.createElement('li');
      li.setAttribute('role', 'none');
      const a = document.createElement('a');
      a.className = 'theme' + (v.version === current ? ' theme-selected' : '');
      a.setAttribute('role', 'menuitem');
      a.href = v.path;
      a.textContent = label(v);
      if (v.version === current) a.setAttribute('aria-current', 'page');
      a.addEventListener('click', event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0) return;
        event.preventDefault();
        target(v).then(url => { location.href = url; });
      });
      li.append(a);
      list.append(li);
      return {v, a};
    });
    const open = () => {
      list.style.display = 'block';
      button.setAttribute('aria-expanded', 'true');
      items.forEach(({v, a}) => target(v).then(url => { a.href = url; }));
      (list.querySelector('.theme-selected') || items[0].a).focus();
    };
    const close = () => {
      list.style.display = 'none';
      button.setAttribute('aria-expanded', 'false');
    };
    button.addEventListener('click', () => (list.style.display === 'block' ? close() : open()));
    document.addEventListener('click', event => { if (!menu.contains(event.target)) close(); });
    list.addEventListener('keydown', event => {
      const links = items.map(i => i.a);
      const at = links.indexOf(document.activeElement);
      if (event.key === 'Escape') { close(); button.focus(); }
      else if (event.key === 'ArrowDown') links[Math.min(at + 1, links.length - 1)].focus();
      else if (event.key === 'ArrowUp') links[Math.max(at - 1, 0)].focus();
      else return;
      event.preventDefault();
      event.stopPropagation();
    });
    menu.append(button, list);
    bar.prepend(menu);

    if (current !== data.newest) {
      const newest = versions.find(v => v.version === data.newest);
      const banner = document.createElement('p');
      banner.className = 'version-banner';
      const link = document.createElement('a');
      link.href = newest.path;
      link.textContent = `this page in ${newest.version}`;
      target(newest).then(url => { link.href = url; });
      banner.append(`These pages are for ${current}. The newest release is ${newest.version}: read `, link, '.');
      const main = document.querySelector('#mdbook-content main');
      if (main) main.prepend(banner);
    }
  };

  fetch('/versions.json', {cache: 'no-cache'})
    .then(r => (r.ok ? r.json() : null))
    .then(data => { if (data && Array.isArray(data.versions) && data.versions.length) show(data); })
    .catch(() => {});
})();
