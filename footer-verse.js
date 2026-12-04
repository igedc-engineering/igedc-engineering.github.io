'use strict';

(() => {
  const footer = document.querySelector('#footerVerse');
  if (!footer) return;

  const verses = [
    ['بشنو این نی چون شکایت می‌کند', 'از جدایی‌ها حکایت می‌کند', 1, 1],
    ['هر کسی کو دور ماند از اصل خویش', 'باز جوید روزگار وصل خویش', 1, 1],
    ['تو مگو ما را بدان شه بار نیست', 'با کریمان کارها دشوار نیست', 1, 9],
    ['از محبت تلخ‌ها شیرین شود', 'از محبت مس‌ها زرین شود', 2, 31],
    ['آب کم جو، تشنگی آور به‌دست', 'تا بجوشد آب از بالا و پست', 3, 151],
  ];
  const key = 'igedc.footer-verse';
  const button = footer.querySelector('[data-show-verse]');
  const source = footer.querySelector('figcaption a');
  let previous = null;
  try {
    previous = sessionStorage.getItem(key);
  } catch { /* The verse can still be shown without storage. */ }

  function showVerse() {
    const candidates = verses.filter(([line]) => line !== previous);
    const [first, second, book, section] = candidates[Math.floor(Math.random() * candidates.length)];
    footer.querySelector('[data-verse-first]').textContent = first;
    footer.querySelector('[data-verse-second]').textContent = second;
    source.textContent = 'مولانا، مثنوی معنوی';
    source.href = `https://ganjoor.net/moulavi/masnavi/daftar${book}/sh${section}`;
    button.textContent = 'یک بیت دیگر';
    previous = first;
    try {
      sessionStorage.setItem(key, first);
    } catch { /* Storage may be unavailable in some embedded browsers. */ }
  }

  button.hidden = false;
  button.addEventListener('click', showVerse);
  showVerse();
})();
