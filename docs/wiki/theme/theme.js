(() => {
  const root = document.documentElement;
  const dark = ['coal', 'navy', 'ayu'];
  const apply = () => root.setAttribute('data-theme', dark.some(name => root.classList.contains(name)) ? 'dark' : 'light');
  apply();
  new MutationObserver(apply).observe(root, {attributes: true, attributeFilter: ['class']});
})();
