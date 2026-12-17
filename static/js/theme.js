/* Applied synchronously in <head> so the page never flashes the wrong theme. */
(function () {
    var theme = 'dark';
    try { theme = localStorage.getItem('sentinel_theme') || 'dark'; } catch (e) {}
    if (theme !== 'light' && theme !== 'dark') theme = 'dark';
    document.documentElement.setAttribute('data-theme', theme);
})();
