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
  const pipelineSource = 'https://www.eia.gov/energyexplained/natural-gas/natural-gas-pipelines.php';
  const storageSource = 'https://www.eia.gov/energyexplained/natural-gas/delivery-and-storage.php';
  const facts = [
    ['ایستگاه‌های تقویت فشار به حفظ جریان گاز در طول مسیر کمک می‌کنند.', pipelineSource],
    ['گاز خروجی چاه پیش از ورود به خط انتقال فرآورش می‌شود تا آب و ناخالصی‌های آن جدا شوند.', storageSource],
    ['مخازن تخلیه‌شده نفت و گاز و حفره‌های نمکی از روش‌های ذخیره‌سازی زیرزمینی گاز هستند.', storageSource],
    ['خطوط جمع‌آوری، گاز را از چاه‌ها به مراکز فرآورش یا خطوط بزرگ‌تر می‌رسانند.', pipelineSource],
  ];

  // Publish only experiences approved by the named unit, keyed by Persian YYYY-MM.
  const monthlyExperiences = {};
  const today = new Date();
  const dateParts = (calendar) => Object.fromEntries(new Intl.DateTimeFormat('en', {
    calendar, timeZone: 'Asia/Tehran', year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(today).map(({ type, value }) => [type, value]));
  const { year, month, day } = dateParts('gregory');
  const dayIndex = Math.floor(Date.UTC(+year, +month - 1, +day) / 86400000);
  const persian = dateParts('persian');
  const experience = monthlyExperiences[`${persian.year}-${persian.month}`];
  if (experience) {
    document.querySelector('#footerExperienceTitle').textContent = `تجربه ماه · ${experience.unit}`;
    document.querySelector('#footerExperienceText').textContent = experience.text;
  }

  const key = 'igedc.footer-verse';
  const button = footer.querySelector('[data-show-verse]');
  const poem = footer.querySelector('blockquote');
  const fact = footer.querySelector('[data-engineering-fact]');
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
    poem.hidden = false;
    fact.hidden = true;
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
  if (dayIndex % 2 === 0) {
    showVerse();
  } else {
    const [text, url] = facts[Math.floor(dayIndex / 2) % facts.length];
    footer.querySelector('[data-engineering-text]').textContent = text;
    poem.hidden = true;
    fact.hidden = false;
    source.textContent = 'منبع: اداره اطلاعات انرژی آمریکا';
    source.href = url;
    button.textContent = 'دیدن بیت مولانا';
  }
})();
