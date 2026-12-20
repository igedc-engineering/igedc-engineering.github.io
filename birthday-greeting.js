/* Birthday announcements for authenticated members only. */
(() => {
  'use strict';
  const root = document.getElementById('appRoot');
  const banner = document.getElementById('birthdayBanner');
  if (!root || !banner) return;
  const title = document.getElementById('birthdayTitle');
  const message = document.getElementById('birthdayMessage');
  const colleagues = document.getElementById('birthdayColleagues');
  let requestId = 0, accountKey = '', lastDate = '', pending = false;
  const dateKey = () => new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Tehran', year: 'numeric', month: '2-digit', day: '2-digit'
  }).format(new Date());
  function hide() {
    banner.hidden = true;
    title.textContent = '';
    message.textContent = '';
    colleagues.textContent = '';
    colleagues.hidden = true;
  }
  function reset() {
    requestId++;
    accountKey = '';
    lastDate = '';
    pending = false;
    hide();
  }
  function render(rows) {
    hide();
    if (!Array.isArray(rows) || !rows.length) return;
    const self = rows.find(row => row.is_self === true);
    const others = rows.filter(row => row.is_self !== true).map(row => row.display_name);
    title.textContent = self ? self.display_name + ' عزیز، تولدت مبارک!' : 'تولد همکاران عزیزمان مبارک!';
    message.textContent = self
      ? 'از طرف خانواده معاونت مهندسی، برایت سلامتی، شادی و موفقیت آرزو می‌کنیم.'
      : 'امروز زادروز ' + others.join('، ') + ' است؛ با بهترین آرزوها برای این همکاران گرامی.';
    if (self && others.length) {
      colleagues.textContent = 'همچنین زادروز ' + others.join('، ') + ' را تبریک می‌گوییم.';
      colleagues.hidden = false;
    }
    banner.hidden = false;
  }
  async function sync() {
    if (root.style.display === 'none' || !session?.access_token || !state.role) {
      reset();
      return;
    }
    const key = [session.email, state.role, state.employeeId].join('|');
    const today = dateKey();
    if (key !== accountKey) {
      reset();
      accountKey = key;
    }
    if (lastDate !== today) hide();
    if (pending || lastDate === today) return;
    const id = ++requestId;
    pending = true;
    try {
      const birthdays = await rpc('kpi_birthdays_today');
      if (id !== requestId || root.style.display === 'none' || accountKey !== key || today !== dateKey()) return;
      render(birthdays);
      lastDate = today;
    } catch (_) {
      if (id === requestId) hide();
      // The dashboard remains usable; retry on the next visibility check.
    } finally {
      if (id === requestId) pending = false;
    }
  }
  new MutationObserver(sync).observe(root, { attributes: true, attributeFilter: ['style'] });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) sync(); });
  window.addEventListener('pageshow', sync);
  window.setInterval(sync, 60_000);
  sync();
})();
