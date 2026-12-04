'use strict';

(() => {
  const footer = document.querySelector('#footerVerse');
  if (!footer) return;

  const verses = [
    ['بشنو این نی چون شکایت می‌کند', 'از جدایی‌ها حکایت می‌کند', 'مولانا، مثنوی معنوی', '/moulavi/masnavi/daftar1/sh1'],
    ['هر کسی کو دور ماند از اصل خویش', 'باز جوید روزگار وصل خویش', 'مولانا، مثنوی معنوی', '/moulavi/masnavi/daftar1/sh1'],
    ['تو مگو ما را بدان شه بار نیست', 'با کریمان کارها دشوار نیست', 'مولانا، مثنوی معنوی', '/moulavi/masnavi/daftar1/sh9'],
    ['از محبت تلخ‌ها شیرین شود', 'از محبت مس‌ها زرین شود', 'مولانا، مثنوی معنوی', '/moulavi/masnavi/daftar2/sh31'],
    ['آب کم جو، تشنگی آور به‌دست', 'تا بجوشد آب از بالا و پست', 'مولانا، مثنوی معنوی', '/moulavi/masnavi/daftar3/sh151'],
    ['به جهان خرم از آنم که جهان خرم از اوست', 'عاشقم بر همه عالم که همه عالم از اوست', 'سعدی، مواعظ', '/saadi/mavaez/ghazal2/sh13'],
    ['تن آدمی شریف است به جان آدمیت', 'نه همین لباس زیباست نشان آدمیت', 'سعدی، مواعظ', '/saadi/mavaez/ghazal2/sh18'],
    ['تو کز محنت دیگران بی‌غمی', 'نشاید که نامت نهند آدمی', 'سعدی، گلستان', '/saadi/golestan/gbab1/sh10'],
    ['درخت دوستی بنشان که کام دل به بار آرد', 'نهال دشمنی برکن که رنج بی‌شمار آرد', 'حافظ، غزلیات', '/hafez/ghazal/sh115'],
    ['یوسف گم‌گشته بازآید به کنعان، غم مخور', 'کلبهٔ احزان شود روزی گلستان، غم مخور', 'حافظ، غزلیات', '/hafez/ghazal/sh255'],
    ['آسایش دو گیتی تفسیر این دو حرف است', 'با دوستان مروت، با دشمنان مدارا', 'حافظ، غزلیات', '/hafez/ghazal/sh5'],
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
    const [first, second, attribution, path] = candidates[Math.floor(Math.random() * candidates.length)];
    footer.querySelector('[data-verse-first]').textContent = first;
    footer.querySelector('[data-verse-second]').textContent = second;
    source.textContent = attribution;
    source.href = `https://ganjoor.net${path}`;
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
