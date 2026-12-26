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

/* The monthly list intentionally uses only expert names and day/month. */
(() => {
  'use strict';
  const root = document.getElementById('appRoot');
  const card = document.getElementById('monthlyBirthdays');
  if (!root || !card) return;
  const title = document.getElementById('monthlyBirthdaysTitle');
  const list = document.getElementById('monthlyBirthdaysList');
  const empty = document.getElementById('monthlyBirthdaysEmpty');
  const months = ['فروردین','اردیبهشت','خرداد','تیر','مرداد','شهریور','مهر','آبان','آذر','دی','بهمن','اسفند'];
  const number = new Intl.NumberFormat('fa-IR', { useGrouping: false });
  const dayKey = () => new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Tehran', year: 'numeric', month: '2-digit', day: '2-digit'
  }).format(new Date());
  let requestId = 0, accountKey = '', lastDay = '', pending = false;
  function allowed() {
    return root.style.display !== 'none' && !!session?.access_token && state.role === 'expert';
  }
  function hide() {
    card.hidden = true;
    list.replaceChildren();
    title.textContent = 'تولدهای این ماه';
    empty.hidden = true;
  }
  function reset() {
    requestId++;
    accountKey = '';
    lastDay = '';
    pending = false;
    hide();
  }
  function render(data) {
    const month = Number(data?.month);
    if (!Number.isInteger(month) || month < 1 || month > 12 || !Array.isArray(data?.birthdays)) throw new Error('Invalid birthday response');
    const rows = data.birthdays.filter(row => row && typeof row.display_name === 'string' && row.display_name.trim()
      && Number(row.birth_month) === month && Number.isInteger(Number(row.birth_day))
      && Number(row.birth_day) >= 1 && Number(row.birth_day) <= (month <= 6 ? 31 : 30));
    rows.sort((a,b) => Number(a.birth_day)-Number(b.birth_day) || a.display_name.localeCompare(b.display_name,'fa'));
    title.textContent = '🎂 تولدهای ' + months[month-1];
    list.replaceChildren(...rows.map(row => {
      const item = document.createElement('li');
      const name = document.createElement('span');
      const day = document.createElement('span');
      name.className = 'birthday-person';
      name.textContent = row.display_name;
      day.className = 'birthday-date';
      day.textContent = number.format(Number(row.birth_day)) + ' ' + months[month-1];
      item.append(name, day);
      return item;
    }));
    empty.hidden = rows.length > 0;
    card.hidden = false;
  }
  async function sync() {
    if (!allowed()) { reset(); return; }
    const key = [session.email, state.role, state.employeeId].join('|');
    const today = dayKey();
    if (key !== accountKey) { reset(); accountKey = key; }
    if (lastDay !== today) hide();
    if (pending || lastDay === today) return;
    const id = ++requestId;
    pending = true;
    try {
      const data = await rpc('kpi_birthdays_this_month');
      if (id !== requestId || !allowed() || accountKey !== key || today !== dayKey()) return;
      render(data);
      lastDay = today;
    } catch (_) {
      if (id === requestId) hide();
      // Retry on the next visibility or timer check without affecting the report form.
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
