(() => {
      // --- State ---
      const state = {
        view: 'home',
        variant: '1',
        booster: 'Вдвоём (lunatik + reallsky)',
        addons: [],
        curMmr: 1200,
        targetMmr: 1877,
        comment: '',
        checks: [false, false, false, false],
        csCurrent: 10,
        csTarget: 17,
        csPickMode: 'current',
        csTouched: false,
      };

      try {
        const savedChecks = JSON.parse(localStorage.getItem('frost_checks') || 'null');
        if (Array.isArray(savedChecks) && savedChecks.length === 4) {
          state.checks = savedChecks.map(Boolean);
        }
      } catch (e) {}

      // --- 120 FPS Hovered-Only Liquid Glass Glint ---
      let activeGlass = null;
      let pendingPointer = null;
      let glintRaf = 0;

      function applyGlint() {
        glintRaf = 0;
        if (!pendingPointer || !activeGlass) return;
        const rect = activeGlass.getBoundingClientRect();
        if (rect.width && rect.height) {
          activeGlass.style.setProperty('--mx', (pendingPointer.x - rect.left) + 'px');
          activeGlass.style.setProperty('--my', (pendingPointer.y - rect.top) + 'px');
        }
      }

      document.addEventListener('pointerover', (e) => {
        const el = e.target.closest('.liquid-glass');
        if (el !== activeGlass) {
          if (activeGlass) activeGlass.classList.remove('glint-active');
          activeGlass = el;
          if (activeGlass) activeGlass.classList.add('glint-active');
        }
      }, { passive: true });

      document.addEventListener('pointermove', (e) => {
        if (!activeGlass) return;
        pendingPointer = { x: e.clientX, y: e.clientY };
        if (!glintRaf) glintRaf = requestAnimationFrame(applyGlint);
      }, { passive: true });

      // --- Rank Helper ---
      function getRank(mmr) {
        if (mmr < 850) return 'Bronze';
        if (mmr < 1100) return 'Silver';
        if (mmr < 1350) return 'Gold';
        if (mmr < 1550) return 'Phoenix';
        if (mmr < 1700) return 'Ranger';
        if (mmr < 1800) return 'Champion';
        if (mmr < 1875) return 'Master';
        if (mmr < 2050) return 'Elite';
        return 'The Legend';
      }

      // --- Views & Dock ---
      const views = {
        home: document.getElementById('view-home'),
        format: document.getElementById('view-format'),
        gallery: document.getElementById('view-gallery'),
        calc: document.getElementById('view-calc'),
        order: document.getElementById('view-order'),
        ranks: document.getElementById('view-ranks'),
        reviews: document.getElementById('view-reviews'),
        admin: document.getElementById('view-admin'),
        faq: document.getElementById('view-faq'),
      };
      const stage = document.getElementById('mainStage');
      const dock = document.getElementById('iosDock');
      const dockBtns = document.querySelectorAll('.dock-btn');

      function switchView(target) {
        if (!views[target] || target === state.view) return;
        const fromEl = views[state.view];
        const toEl = views[target];
        fromEl.classList.remove('visible');
        setTimeout(() => {
          fromEl.classList.remove('active');
          toEl.classList.add('active');
          stage.classList.toggle('home-mode', target === 'home');
          dock.classList.toggle('visible', target !== 'home');
          dockBtns.forEach((b) => b.classList.toggle('active', b.dataset.nav === target));
          window.scrollTo({ top: 0, behavior: 'smooth' });
          requestAnimationFrame(() => requestAnimationFrame(() => toEl.classList.add('visible')));
        }, 180);
        state.view = target;
      }

      document.querySelectorAll('[data-nav]').forEach((el) => {
        el.addEventListener('click', () => switchView(el.dataset.nav));
      });

      // --- Timeline Steps ---
      const stepTexts = [
        '<strong>Шаг 1 — Заявка в Telegram:</strong> отправляете готовую заявку @Uninp84 или @lunnattikk, согласовываем цель, формат и время старта.',
        '<strong>Шаг 2 — Привязка Facebook:</strong> проверяем, что аккаунт привязан к Facebook. Если нужно — бесплатно помогаем с перевязкой в Discord.',
        '<strong>Шаг 3 — Защита инвентаря:</strong> перед началом вы переносите дорогие скины и голду на дополнительный аккаунт (твинк).',
        '<strong>Шаг 4 — Процесс буста:</strong> играем вдвоём на аккаунте (2–8 ч) или в пати с вами (5–20 ч). По желанию шлём отчёты и стримим в Discord.',
        '<strong>Шаг 5 — Готовый результат:</strong> вы проверяете достигнутый ранг и MMR. Отчёты публикуются в канале @relallskyy1488.',
      ];
      const timelineDetail = document.getElementById('timelineDetail');
      const timelineSteps = document.querySelectorAll('.t-step');
      function setStep(idx) {
        timelineSteps.forEach((btn, i) => btn.classList.toggle('active', i === idx));
        timelineDetail.innerHTML = stepTexts[idx];
      }
      timelineSteps.forEach((btn) => btn.addEventListener('click', () => setStep(parseInt(btn.dataset.step, 10) || 0)));
      setStep(0);

      // --- Order Preview & Direct Telegram Links ---
      const summary = document.getElementById('selectedSummary');
      const previewEl = document.getElementById('orderPreview');
      const sendUninp = document.getElementById('sendUninp');
      const sendLunatik = document.getElementById('sendLunatik');

      function renderOrderPreview() {
        const vLabel = state.variant === '1'
          ? 'Вариант 1 (вдвоём на аккаунте, 2–8 ч)'
          : 'Вариант 2 (игра в пати с напарником, 5–20 ч)';
        const delta = Math.max(0, state.targetMmr - state.curMmr);
        const curRank = getRank(state.curMmr);
        const tgtRank = getRank(state.targetMmr);
        let text = `Заявка на буст «Союзники» (оплата звёздами, цена индивидуально)\n• Формат: ${vLabel}\n• Команда: ${state.booster}\n• Цель: ${state.curMmr} (${curRank}) → ${state.targetMmr} (${tgtRank}) [+${delta} MMR]`;
        if (state.addons.length) text += `\n• Опции: ${state.addons.join(', ')}`;
        if (state.csTouched && typeof csRanks !== 'undefined') {
          text += `\n• Звание SO2: ${csRanks[state.csCurrent].en} (${csRanks[state.csCurrent].mmr}) → ${csRanks[state.csTarget].en} (${csRanks[state.csTarget].mmr})`;
        }
        if (state.comment.trim()) text += `\n• Комментарий: ${state.comment.trim()}`;

        previewEl.textContent = text;
        const encoded = encodeURIComponent(text);
        sendUninp.href = `https://t.me/Uninp84?text=${encoded}`;
        sendLunatik.href = `https://t.me/lunnattikk?text=${encoded}`;

        if (summary) {
          summary.textContent = `Вариант ${state.variant} (${state.variant === '1' ? '2–8 ч' : '5–20 ч'}) • ${state.booster}`;
        }
      }

      // --- Boosters & Variants & Addons ---
      const boosterTiles = document.querySelectorAll('.booster-tile');
      const segment = document.getElementById('variantSegment');
      const segBtns = document.querySelectorAll('.seg-btn');
      const variantCards = document.querySelectorAll('.variant-card');

      function setVariant(id) {
        state.variant = id;
        segment.dataset.active = id;
        segBtns.forEach((b) => {
          const active = b.dataset.variant === id;
          b.classList.toggle('active', active);
          b.setAttribute('aria-selected', String(active));
        });
        variantCards.forEach((c) => {
          const active = c.dataset.variant === id;
          c.classList.toggle('selected', active);
          c.setAttribute('aria-pressed', String(active));
        });
        renderOrderPreview();
      }
      segBtns.forEach((b) => b.addEventListener('click', () => setVariant(b.dataset.variant)));
      variantCards.forEach((c) => {
        c.addEventListener('click', () => setVariant(c.dataset.variant));
        c.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setVariant(c.dataset.variant); } });
      });

      boosterTiles.forEach((tile) => {
        const pick = () => {
          state.booster = tile.dataset.booster;
          boosterTiles.forEach((t) => t.classList.toggle('selected', t === tile));
          renderOrderPreview();
        };
        tile.addEventListener('click', pick);
        tile.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
      });

      document.querySelectorAll('.addon-chip').forEach((chip) => {
        chip.addEventListener('click', () => {
          const name = chip.dataset.addon;
          const idx = state.addons.indexOf(name);
          if (idx === -1) state.addons.push(name);
          else state.addons.splice(idx, 1);
          const active = idx === -1;
          chip.classList.toggle('active', active);
          chip.querySelector('.addon-dot').textContent = active ? '✓' : '';
          renderOrderPreview();
        });
      });

      // --- Calculator & Rank Roadmap ---
      const curInput = document.getElementById('curMmr');
      const targetInput = document.getElementById('targetMmr');
      const curVal = document.getElementById('curMmrVal');
      const targetVal = document.getElementById('targetMmrVal');
      const curRankName = document.getElementById('curRankName');
      const tgtRankName = document.getElementById('tgtRankName');
      const rankLineFill = document.getElementById('rankLineFill');
      const deltaEl = document.getElementById('deltaMmr');
      const estWins = document.getElementById('estWins');
      const estFast = document.getElementById('estFast');
      const estDuo = document.getElementById('estDuo');

      function updateCalc() {
        let cur = parseInt(curInput.value, 10) || 1200;
        let tgt = parseInt(targetInput.value, 10) || 1877;
        if (tgt < cur) { tgt = cur; targetInput.value = String(tgt); }
        state.curMmr = cur;
        state.targetMmr = tgt;
        const diff = tgt - cur;

        curVal.textContent = `${cur} MMR`;
        targetVal.textContent = `${tgt} MMR`;
        curRankName.textContent = getRank(cur);
        tgtRankName.textContent = getRank(tgt);
        rankLineFill.style.width = `${Math.min(100, Math.max(8, (diff / 1200) * 100))}%`;

        deltaEl.textContent = `+${diff}`;
        estWins.textContent = diff === 0 ? '0' : `~${Math.ceil(diff / 21)}`;
        const minFast = Math.max(2, Math.round(diff / 140));
        const maxFast = Math.max(minFast + 1, Math.round(diff / 75));
        const minDuo = Math.max(5, Math.round(diff / 75));
        const maxDuo = Math.max(minDuo + 2, Math.round(diff / 40));
        estFast.textContent = diff === 0 ? '0 ч' : `~${minFast}–${maxFast} ч`;
        estDuo.textContent = diff === 0 ? '0 ч' : `~${minDuo}–${maxDuo} ч`;
        renderOrderPreview();
      }

      curInput.addEventListener('input', updateCalc);
      targetInput.addEventListener('input', updateCalc);

      document.querySelectorAll('[data-preset]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const [a, b] = btn.dataset.preset.split(',');
          curInput.value = a;
          targetInput.value = b;
          updateCalc();
          showToast(`Цель: ${btn.textContent}`);
        });
      });

      // --- Checklist & Safety Readiness ---
      const checkRows = document.querySelectorAll('.check-row');
      const checkCount = document.getElementById('checkCount');
      const checkProgress = document.getElementById('checkProgress');
      const readyBadge = document.getElementById('readyBadge');

      function renderChecks() {
        let done = 0;
        checkRows.forEach((row, i) => {
          const isDone = Boolean(state.checks[i]);
          if (isDone) done++;
          row.classList.toggle('done', isDone);
          row.setAttribute('aria-checked', String(isDone));
          row.querySelector('.check-box').innerHTML = isDone
            ? '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"></polyline></svg>'
            : '';
        });
        checkCount.textContent = `${done}/4`;
        checkProgress.style.width = `${(done / 4) * 100}%`;
        const allOk = done === 4;
        readyBadge.textContent = allOk ? 'Готов к бусту!' : 'Нужна подготовка';
        readyBadge.classList.toggle('ok', allOk);
        try { localStorage.setItem('frost_checks', JSON.stringify(state.checks)); } catch (e) {}
      }

      checkRows.forEach((row, i) => {
        const toggle = () => { state.checks[i] = !state.checks[i]; renderChecks(); };
        row.addEventListener('click', toggle);
        row.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } });
      });

      // --- Comment, Toast & Copy ---
      document.getElementById('orderComment').addEventListener('input', (e) => {
        state.comment = e.target.value;
        renderOrderPreview();
      });

      const toastEl = document.getElementById('toast');
      let toastTimer = null;
      function showToast(msg) {
        toastEl.textContent = msg;
        toastEl.classList.add('show');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(() => toastEl.classList.remove('show'), 2100);
      }

      function copyText(text, label) {
        const ok = () => showToast(label || ('Скопировано: ' + text));
        const fallback = () => {
          const ta = document.createElement('textarea');
          ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
          document.body.appendChild(ta); ta.select();
          try { document.execCommand('copy'); ok(); } catch (e) { showToast('Не удалось скопировать'); }
          document.body.removeChild(ta);
        };
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(ok).catch(fallback);
        } else { fallback(); }
      }

      document.getElementById('copyOrderBtn').addEventListener('click', () => copyText(previewEl.textContent, 'Заявка скопирована'));
      document.querySelectorAll('[data-copy]').forEach((btn) => btn.addEventListener('click', () => copyText(btn.dataset.copy)));

      // --- FAQ ---
      document.querySelectorAll('.faq-item .faq-q').forEach((btn) => {
        btn.addEventListener('click', () => {
          const item = btn.parentElement;
          const wasOpen = item.classList.contains('open');
          document.querySelectorAll('.faq-item').forEach((el) => el.classList.remove('open'));
          if (!wasOpen) item.classList.add('open');
        });
      });

      // --- Gallery & Lightbox ---
      const galleryData = [
        {
          src: 'img/gallery_1.jpg',
          title: 'THE LEGEND — 2109 MMR',
          desc: 'Итог матча: +20 MMR (результат матча +15, разница в раундах +4, превосходство в команде +1).',
        },
        {
          src: 'img/gallery_2.jpg',
          title: 'Профиль игрока — Сезон 12',
          desc: 'Союзники: ELITE (1877 MMR), Соревновательный: GOLD 3 (1286 MMR), Дуэль: GOLD 3 (1235 MMR). Процент побед: 68% (40 побед / 19 поражений), K/D 0.88, 332 матча, 209 ч в игре.',
        },
        {
          src: 'img/gallery_3.jpg',
          title: 'THE LEGEND — 2214 MMR',
          desc: 'Итог матча: +22 MMR (результат матча +15, разница в раундах +4, превосходство в команде +3).',
        },
      ];

      const filterPills = document.querySelectorAll('.filter-pill[data-filter]');
      const galleryCards = document.querySelectorAll('.gallery-card');
      filterPills.forEach((pill) => {
        pill.addEventListener('click', () => {
          const f = pill.dataset.filter;
          filterPills.forEach((p) => p.classList.toggle('active', p === pill));
          galleryCards.forEach((card) => card.classList.toggle('hidden', f !== 'all' && card.dataset.category !== f));
        });
      });

      const lb = document.getElementById('lightbox');
      const lbImg = document.getElementById('lbImg');
      const lbTitle = document.getElementById('lbTitle');
      const lbCaption = document.getElementById('lbCaption');
      const lbCounter = document.getElementById('lbCounter');
      let lbIndex = 0;

      function renderLightbox() {
        const item = galleryData[lbIndex];
        lbImg.src = item.src; lbImg.alt = item.title;
        lbTitle.textContent = item.title; lbCaption.textContent = item.desc;
        lbCounter.textContent = `${lbIndex + 1} / ${galleryData.length}`;
      }
      function openLightbox(idx) {
        lbIndex = idx; renderLightbox(); lb.classList.add('active');
        requestAnimationFrame(() => requestAnimationFrame(() => lb.classList.add('visible')));
      }
      function closeLightbox() {
        lb.classList.remove('visible');
        setTimeout(() => lb.classList.remove('active'), 220);
      }
      function stepLightbox(dir) { lbIndex = (lbIndex + dir + galleryData.length) % galleryData.length; renderLightbox(); }

      galleryCards.forEach((card) => {
        const open = () => openLightbox(parseInt(card.dataset.index, 10) || 0);
        card.addEventListener('click', open);
        card.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); open(); } });
      });
      document.getElementById('lbClose').addEventListener('click', closeLightbox);
      document.getElementById('lbPrev').addEventListener('click', () => stepLightbox(-1));
      document.getElementById('lbNext').addEventListener('click', () => stepLightbox(1));
      lb.addEventListener('click', (e) => { if (e.target === lb) closeLightbox(); });

      document.addEventListener('keydown', (e) => {
        if (lb.classList.contains('active')) {
          if (e.key === 'Escape') closeLightbox();
          if (e.key === 'ArrowLeft') stepLightbox(-1);
          if (e.key === 'ArrowRight') stepLightbox(1);
        } else if (e.key === 'Escape' && state.view !== 'home') {
          switchView('home');
        }
      });

      
      // --- Standoff 2: 18 Ranks Table & Crisp Vector Emblems ---
      const csRanks = [
        { en: 'Bronze I', ru: 'Бронза I', tier: 'Bronze', n: 1, mmr: '250–299', mid: 275 },
        { en: 'Bronze II', ru: 'Бронза II', tier: 'Bronze', n: 2, mmr: '300–399', mid: 350 },
        { en: 'Bronze III', ru: 'Бронза III', tier: 'Bronze', n: 3, mmr: '400–499', mid: 450 },
        { en: 'Bronze IV', ru: 'Бронза IV', tier: 'Bronze', n: 4, mmr: '500–599', mid: 550 },
        { en: 'Silver I', ru: 'Серебро I', tier: 'Silver', n: 1, mmr: '600–699', mid: 650 },
        { en: 'Silver II', ru: 'Серебро II', tier: 'Silver', n: 2, mmr: '700–799', mid: 750 },
        { en: 'Silver III', ru: 'Серебро III', tier: 'Silver', n: 3, mmr: '800–899', mid: 850 },
        { en: 'Silver IV', ru: 'Серебро IV', tier: 'Silver', n: 4, mmr: '900–999', mid: 950 },
        { en: 'Gold I', ru: 'Золото I', tier: 'Gold', n: 1, mmr: '1000–1099', mid: 1050 },
        { en: 'Gold II', ru: 'Золото II', tier: 'Gold', n: 2, mmr: '1100–1199', mid: 1150 },
        { en: 'Gold III', ru: 'Золото III', tier: 'Gold', n: 3, mmr: '1200–1299', mid: 1250 },
        { en: 'Gold IV', ru: 'Золото IV', tier: 'Gold', n: 4, mmr: '1300–1399', mid: 1350 },
        { en: 'Phoenix', ru: 'Феникс', tier: 'Phoenix', n: 0, mmr: '1400–1499', mid: 1450 },
        { en: 'Ranger', ru: 'Рейнджер', tier: 'Ranger', n: 0, mmr: '1500–1599', mid: 1550 },
        { en: 'Champion', ru: 'Чемпион', tier: 'Champion', n: 0, mmr: '1600–1699', mid: 1650 },
        { en: 'Master', ru: 'Мастер', tier: 'Master', n: 0, mmr: '1700–1799', mid: 1750 },
        { en: 'Elite', ru: 'Элита', tier: 'Elite', n: 0, mmr: '1800–2099', mid: 1950 },
        { en: 'The Legend', ru: 'Легенда', tier: 'Legend', n: 0, mmr: '2100–5000', mid: 2150 },
      ];

      const rankImgMap = {
        'bronze_1': 'img/ranks/bronze_1.png',
        'bronze_2': 'img/ranks/bronze_2.png',
        'bronze_3': 'img/ranks/bronze_3.png',
        'bronze_4': 'img/ranks/bronze_4.png',
        'silver_1': 'img/ranks/silver_1.png',
        'silver_2': 'img/ranks/silver_2.png',
        'silver_3': 'img/ranks/silver_3.png',
        'silver_4': 'img/ranks/silver_4.png',
        'gold_1': 'img/ranks/gold_1.png',
        'gold_2': 'img/ranks/gold_2.png',
        'gold_3': 'img/ranks/gold_3.png',
        'gold_4': 'img/ranks/gold_4.png',
        'phoenix': 'img/ranks/phoenix.png',
        'ranger': 'img/ranks/ranger.png',
        'champion': 'img/ranks/champion.png',
        'master': 'img/ranks/master.png',
        'elite': 'img/ranks/elite.png',
        'legend': 'img/ranks/legend.png',
      };
      const rankKeys = ['bronze_1', 'bronze_2', 'bronze_3', 'bronze_4', 'silver_1', 'silver_2', 'silver_3', 'silver_4', 'gold_1', 'gold_2', 'gold_3', 'gold_4', 'phoenix', 'ranger', 'champion', 'master', 'elite', 'legend'];
      function rankSvg(rank) {
        const idx = csRanks.indexOf(rank);
        const key = rankKeys[idx] || 'legend';
        return `<img class="cs-badge-svg" src="${rankImgMap[key]}" alt="${rank.en}" loading="lazy" />`;
      }

      const csTableBody = document.getElementById('csTableBody');
      const csPickModeEl = document.getElementById('csPickMode');
      const csModeBtns = document.querySelectorAll('[data-pick-mode]');
      const curRankBox = document.getElementById('curRankBox');
      const tgtRankBox = document.getElementById('tgtRankBox');
      const curCsBadge = document.getElementById('curCsBadge');
      const tgtCsBadge = document.getElementById('tgtCsBadge');
      const curCsName = document.getElementById('curCsName');
      const tgtCsName = document.getElementById('tgtCsName');
      const csStepsPill = document.getElementById('csStepsPill');
      const csFooterNote = document.getElementById('csFooterNote');

      function setCsMode(mode) {
        state.csPickMode = mode;
        csPickModeEl.dataset.active = mode === 'current' ? '1' : '2';
        csModeBtns.forEach((b) => {
          const active = b.dataset.pickMode === mode;
          b.classList.toggle('active', active);
          b.setAttribute('aria-selected', String(active));
        });
        curRankBox.classList.toggle('active-pick', mode === 'current');
        tgtRankBox.classList.toggle('active-pick', mode === 'target');
      }

      function renderCsRanks() {
        const cur = csRanks[state.csCurrent];
        const tgt = csRanks[state.csTarget];
        curCsBadge.innerHTML = rankSvg(cur);
        tgtCsBadge.innerHTML = rankSvg(tgt);
        curCsName.textContent = cur.en;
        tgtCsName.textContent = tgt.en;
        const diff = state.csTarget - state.csCurrent;
        csStepsPill.textContent = diff > 0 ? `+${diff} званий` : diff === 0 ? '0' : `${diff}`;
        csFooterNote.textContent = `Выбрано: ${cur.en} (${cur.mmr}) → ${tgt.en} (${tgt.mmr})`;

        csTableBody.innerHTML = csRanks.map((r, i) => {
          let cls = '';
          let status = '<span class="cs-status">—</span>';
          if (i === state.csCurrent && i === state.csTarget) {
            cls = 'is-current';
            status = '<span class="cs-status cur">Выбрано</span>';
          } else if (i === state.csCurrent) {
            cls = 'is-current';
            status = '<span class="cs-status cur">Моё</span>';
          } else if (i === state.csTarget) {
            cls = 'is-target';
            status = '<span class="cs-status tgt">Хочу</span>';
          } else if (i > state.csCurrent && i < state.csTarget) {
            cls = 'in-range';
            status = '<span class="cs-status mid">На пути</span>';
          }
          return `<tr class="${cls}" data-cs-idx="${i}">
            <td style="font-variant-numeric:tabular-nums; opacity:0.65;">${i + 1}</td>
            <td>${rankSvg(r)}</td>
            <td><span class="cs-rank-en">${r.en}</span><span class="cs-rank-ru">${r.ru}</span></td>
            <td style="font-variant-numeric:tabular-nums; color:#e2f0ff;">${r.mmr}</td>
            <td>${status}</td>
          </tr>`;
        }).join('');

        csTableBody.querySelectorAll('tr').forEach((tr) => {
          tr.addEventListener('click', () => {
            const idx = parseInt(tr.dataset.csIdx, 10);
            state.csTouched = true;
            if (state.csPickMode === 'current') {
              state.csCurrent = idx;
              if (state.csTarget < idx) state.csTarget = idx;
              setCsMode('target');
              showToast(`Моё звание: ${csRanks[idx].en}`);
            } else {
              state.csTarget = idx;
              if (state.csTarget < state.csCurrent) state.csCurrent = idx;
              showToast(`Цель: ${csRanks[idx].en}`);
            }
            // Sync calculator sliders
            curInput.value = String(Math.max(500, Math.min(2400, csRanks[state.csCurrent].mid)));
            targetInput.value = String(Math.max(600, Math.min(2600, csRanks[state.csTarget].mid)));
            updateCalc();
            renderCsRanks();
          });
        });
      }

      csModeBtns.forEach((b) => b.addEventListener('click', () => setCsMode(b.dataset.pickMode)));
      curRankBox.addEventListener('click', () => setCsMode('current'));
      tgtRankBox.addEventListener('click', () => setCsMode('target'));
      renderCsRanks();


      // --- Server-Ready Admin Panel & Review Moderation (NO fake Google login) ---
      const defaultReviews = [
        { id: 1, stars: 5, text: 'взял 1 вариант закинул скины на твинк и через часов 5 уже элит был все четко без обмана', meta: 'Вариант 1 • Демо', status: 'approved', reply: '' },
        { id: 2, stars: 4, text: 'ожидал если честно чуть быстрее но доапали нормально потом все равно доволен', meta: 'Вариант 2 • Демо', status: 'approved', reply: 'Спасибо за отзыв! В соло обычно занимает чуть больше времени.' },
        { id: 3, stars: 5, text: 'пацаны помогли в дс перевезать на фейсбук а то я сам не шарил респект', meta: 'Помощь в Discord • Демо', status: 'approved', reply: '' },
        { id: 4, stars: 4, text: 'норм сыгрались с lunatik только вечером долго ждал старт а так все гуд ранг апнули', meta: 'В пати • Демо', status: 'approved', reply: '' },
        { id: 5, stars: 5, text: 'думал развод сначало но скинул все на твинк и не пожалел легенду забрали', meta: 'Вариант 1 • Демо', status: 'approved', reply: '' },
        { id: 6, stars: 3, text: 'ожидал больше по скорости в соло реально долго идет лучше брать 1 вариант вдвоем', meta: 'Вариант 2 • Демо', status: 'flagged', reply: '' },
      ];

      let siteSettings = { brandTitle: 'FROST BOOST', ownerHandle: 'Uninp84', channelHandle: 'relallskyy1488' };
      let reviews = [...defaultReviews];
      let savedOrders = [];
      let adminToken = '';
      let serverOnline = false;
      let admRevFilter = 'all';

      try {
        const sr = JSON.parse(localStorage.getItem('frost_reviews') || 'null');
        if (Array.isArray(sr) && sr.length) reviews = sr;
        const so = JSON.parse(localStorage.getItem('frost_orders') || 'null');
        if (Array.isArray(so)) savedOrders = so;
        const ss = JSON.parse(localStorage.getItem('frost_settings') || 'null');
        if (ss && typeof ss === 'object') siteSettings = { ...siteSettings, ...ss };
      } catch (e) {}

      function persistLocal() {
        try {
          localStorage.setItem('frost_reviews', JSON.stringify(reviews));
          localStorage.setItem('frost_orders', JSON.stringify(savedOrders));
          localStorage.setItem('frost_settings', JSON.stringify(siteSettings));
        } catch (e) {}
      }

      async function detectServer() {
        const dot = document.getElementById('serverDot');
        const txt = document.getElementById('serverStatusText');
        try {
          const res = await fetch('/api/state', { method: 'GET' });
          if (res.ok) {
            const data = await res.json();
            if (data.settings) siteSettings = { ...siteSettings, ...data.settings };
            if (Array.isArray(data.reviews)) reviews = data.reviews;
            serverOnline = true;
            if (dot) dot.classList.add('online');
            if (txt) txt.textContent = 'Сервер подключён';
            applySettings();
            renderPublicReviews();
            return;
          }
        } catch (e) {}
        serverOnline = false;
        if (dot) dot.classList.remove('online');
        if (txt) txt.textContent = 'Предпросмотр (без сервера)';
      }

      async function apiSync(path, method, body) {
        if (!serverOnline) { persistLocal(); return null; }
        const headers = { 'Content-Type': 'application/json' };
        if (adminToken) headers['x-admin-token'] = adminToken;
        try {
          const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
          if (!res.ok) return null;
          return await res.json();
        } catch (e) {
          return null;
        }
      }

      function starStr(n) {
        const k = Math.max(1, Math.min(5, parseInt(n, 10) || 5));
        return '★'.repeat(k) + '☆'.repeat(5 - k);
      }

      function escHtml(s) {
        return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
      }

      function applySettings() {
        const titleEl = document.querySelector('.brand-title');
        if (titleEl) titleEl.textContent = siteSettings.brandTitle;
        const admBrand = document.getElementById('admBrandTitle');
        const admOwner = document.getElementById('admOwnerHandle');
        const admChan = document.getElementById('admChannelHandle');
        if (admBrand) admBrand.value = siteSettings.brandTitle;
        if (admOwner) admOwner.value = siteSettings.ownerHandle;
        if (admChan) admChan.value = siteSettings.channelHandle;
      }

      function renderPublicReviews() {
        const grid = document.getElementById('publicReviewsGrid');
        if (!grid) return;
        const shown = reviews.filter((r) => r.status === 'approved');
        if (!shown.length) {
          grid.innerHTML = '<div class="review-card"><p class="review-text">Пока нет одобренных отзывов.</p></div>';
          return;
        }
        grid.innerHTML = shown.map((r) => `
          <article class="review-card">
            <div class="review-top">
              <span class="review-stars">${starStr(r.stars)}</span>
              <span class="review-demo-tag">Демо</span>
            </div>
            <p class="review-text">${escHtml(r.text)}</p>
            ${r.reply ? `<div class="review-reply"><strong>Ответ администратора</strong>${escHtml(r.reply)}</div>` : ''}
            <div class="review-meta">${escHtml(r.meta || 'Отзыв')}</div>
          </article>
        `).join('');
      }

      function renderAdminPanel() {
        const totalEl = document.getElementById('admReviewTotal');
        const pendEl = document.getElementById('admReviewPending');
        const ordCountEl = document.getElementById('admOrderCount');
        if (totalEl) totalEl.textContent = String(reviews.length);
        if (pendEl) pendEl.textContent = String(reviews.filter((r) => r.status !== 'approved').length);
        if (ordCountEl) ordCountEl.textContent = String(savedOrders.length);

        const list = document.getElementById('admReviewsList');
        if (list) {
          const filtered = admRevFilter === 'all' ? reviews : reviews.filter((r) => r.status === admRevFilter);
          if (!filtered.length) {
            list.innerHTML = '<div class="adm-review-card"><span style="color:var(--text-tertiary);font-size:13px;">В этом фильтре отзывов нет.</span></div>';
          } else {
            list.innerHTML = filtered.map((r) => {
              const stLabel = r.status === 'approved' ? 'Одобрен' : r.status === 'flagged' ? 'Помечен' : 'На проверке';
              return `<div class="adm-review-card" data-rid="${r.id}">
                <div class="adm-review-head">
                  <span class="review-stars">${starStr(r.stars)}</span>
                  <span class="status-badge ${r.status}">${stLabel}</span>
                </div>
                <textarea class="adm-textarea" data-field="text">${escHtml(r.text)}</textarea>
                <input type="text" class="order-input" data-field="reply" placeholder="Комментарий администратора к отзыву (виден под отзывом)" value="${escHtml(r.reply || '')}" />
                <div class="adm-actions">
                  <button type="button" class="adm-mini-btn ok" data-act="approve">Одобрить</button>
                  <button type="button" class="adm-mini-btn warn" data-act="pending">На проверку</button>
                  <button type="button" class="adm-mini-btn danger" data-act="flag">Пометить</button>
                  <button type="button" class="adm-mini-btn" data-act="save">Сохранить текст/ответ</button>
                  <button type="button" class="adm-mini-btn danger" data-act="delete">Удалить</button>
                </div>
              </div>`;
            }).join('');

            list.querySelectorAll('.adm-review-card').forEach((card) => {
              const id = parseInt(card.dataset.rid, 10);
              const rev = reviews.find((x) => x.id === id);
              if (!rev) return;
              card.querySelectorAll('[data-act]').forEach((btn) => {
                btn.addEventListener('click', async () => {
                  const act = btn.dataset.act;
                  if (act === 'approve') rev.status = 'approved';
                  else if (act === 'pending') rev.status = 'pending';
                  else if (act === 'flag') rev.status = 'flagged';
                  else if (act === 'save') {
                    rev.text = card.querySelector('[data-field="text"]').value.trim();
                    rev.reply = card.querySelector('[data-field="reply"]').value.trim();
                  } else if (act === 'delete') {
                    reviews = reviews.filter((x) => x.id !== id);
                    await apiSync(`/api/reviews/${id}`, 'DELETE');
                    persistLocal(); renderPublicReviews(); renderAdminPanel();
                    showToast('Отзыв удалён');
                    return;
                  }
                  await apiSync(`/api/reviews/${id}`, 'PUT', rev);
                  persistLocal(); renderPublicReviews(); renderAdminPanel();
                  showToast('Изменения сохранены');
                });
              });
            });
          }
        }

        const oList = document.getElementById('admOrdersList');
        if (oList) {
          if (!savedOrders.length) {
            oList.innerHTML = '<div class="admin-order-item"><span>Пока нет заявок. Нажмите «Скопировать и сохранить» в разделе заказа.</span></div>';
          } else {
            oList.innerHTML = savedOrders.map((o, idx) =>
              `<div class="admin-order-item"><div><strong style="color:#fff;">${escHtml(o.time)}</strong><br/>${escHtml(o.text).replace(/\n/g, '<br/>')}</div><button type="button" class="filter-pill" data-del-order="${idx}">✕</button></div>`
            ).join('');
            oList.querySelectorAll('[data-del-order]').forEach((b) => {
              b.addEventListener('click', async () => {
                const i = parseInt(b.dataset.delOrder, 10);
                savedOrders.splice(i, 1);
                await apiSync('/api/orders', 'PUT', { orders: savedOrders });
                persistLocal(); renderAdminPanel();
              });
            });
          }
        }
      }

      document.querySelectorAll('#admRevFilters [data-rf]').forEach((btn) => {
        btn.addEventListener('click', () => {
          admRevFilter = btn.dataset.rf;
          document.querySelectorAll('#admRevFilters .filter-pill').forEach((p) => p.classList.toggle('active', p === btn));
          renderAdminPanel();
        });
      });

      document.getElementById('addRevBtn').addEventListener('click', async () => {
        const text = document.getElementById('newRevText').value.trim();
        if (!text) { showToast('Введите текст отзыва'); return; }
        const rev = {
          id: Date.now(),
          stars: parseInt(document.getElementById('newRevStars').value, 10) || 5,
          text,
          meta: document.getElementById('newRevMeta').value.trim() || 'Новый отзыв',
          status: 'approved',
          reply: '',
        };
        reviews.unshift(rev);
        document.getElementById('newRevText').value = '';
        document.getElementById('newRevMeta').value = '';
        await apiSync('/api/reviews', 'POST', rev);
        persistLocal(); renderPublicReviews(); renderAdminPanel();
        showToast('Отзыв добавлен');
      });

      document.getElementById('copyOrderBtn').addEventListener('click', async () => {
        const txt = document.getElementById('orderPreview').textContent;
        const ord = { id: Date.now(), time: new Date().toLocaleString('ru-RU'), text: txt };
        savedOrders.unshift(ord);
        savedOrders = savedOrders.slice(0, 50);
        await apiSync('/api/orders', 'POST', ord);
        persistLocal(); renderAdminPanel();
      });

      document.getElementById('openAdminBtn').addEventListener('click', () => {
        switchView('admin');
        renderAdminPanel();
      });

      document.getElementById('adminUnlockBtn').addEventListener('click', async () => {
        const pin = document.getElementById('adminPinInput').value.trim();
        if (serverOnline) {
          const res = await fetch('/api/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ password: pin }),
          });
          if (!res.ok) { showToast('Неверный пароль'); return; }
          const data = await res.json();
          adminToken = data.token;
          if (Array.isArray(data.orders)) savedOrders = data.orders;
        } else if (pin !== '2026') {
          showToast('Неверный пароль (демо: 2026)');
          return;
        }
        document.getElementById('adminLockBox').style.display = 'none';
        document.getElementById('adminContent').style.display = 'block';
        applySettings();
        renderAdminPanel();
        showToast('Админ-панель открыта');
      });

      document.getElementById('admLockBtn').addEventListener('click', () => {
        adminToken = '';
        document.getElementById('adminLockBox').style.display = 'block';
        document.getElementById('adminContent').style.display = 'none';
        document.getElementById('adminPinInput').value = '';
      });

      document.getElementById('admSaveBtn').addEventListener('click', async () => {
        siteSettings.brandTitle = document.getElementById('admBrandTitle').value.trim() || 'FROST BOOST';
        siteSettings.ownerHandle = document.getElementById('admOwnerHandle').value.trim().replace(/^@/, '') || 'Uninp84';
        siteSettings.channelHandle = document.getElementById('admChannelHandle').value.trim().replace(/^@/, '') || 'relallskyy1488';
        await apiSync('/api/settings', 'PUT', siteSettings);
        persistLocal(); applySettings();
        showToast('Настройки сохранены');
      });

      document.getElementById('admResetBtn').addEventListener('click', async () => {
        siteSettings = { brandTitle: 'FROST BOOST', ownerHandle: 'Uninp84', channelHandle: 'relallskyy1488' };
        await apiSync('/api/settings', 'PUT', siteSettings);
        persistLocal(); applySettings();
        showToast('Настройки сброшены');
      });

      document.getElementById('admClearOrders').addEventListener('click', async () => {
        savedOrders = [];
        await apiSync('/api/orders', 'PUT', { orders: [] });
        persistLocal(); renderAdminPanel();
        showToast('Заявки очищены');
      });

      document.getElementById('admExportOrders').addEventListener('click', () => {
        const blob = new Blob([JSON.stringify({ settings: siteSettings, reviews, orders: savedOrders }, null, 2)], { type: 'application/json' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = 'frost_boost_export.json';
        a.click();
        showToast('JSON экспортирован');
      });

      applySettings();
      renderPublicReviews();
      renderAdminPanel();
      detectServer();

      // Init
      updateCalc();
      renderChecks();
      renderOrderPreview();

      // --- 120 FPS Sprite-Cached Delta-Time Snowfall Engine ---
      const canvas = document.getElementById('snowCanvas');
      const ctx = canvas.getContext('2d', { alpha: true });

      // Pre-render soft bokeh & crisp snowflake sprites once (huge GPU win)
      function makeSprite(size, soft) {
        const off = document.createElement('canvas');
        off.width = size; off.height = size;
        const octx = off.getContext('2d');
        const c = size / 2;
        const g = octx.createRadialGradient(c, c, 0, c, c, c);
        if (soft) {
          g.addColorStop(0, 'rgba(255, 255, 255, 0.92)');
          g.addColorStop(0.35, 'rgba(210, 238, 255, 0.45)');
          g.addColorStop(1, 'rgba(210, 238, 255, 0)');
        } else {
          g.addColorStop(0, 'rgba(255, 255, 255, 0.98)');
          g.addColorStop(0.65, 'rgba(230, 245, 255, 0.8)');
          g.addColorStop(1, 'rgba(230, 245, 255, 0)');
        }
        octx.fillStyle = g;
        octx.fillRect(0, 0, size, size);
        return off;
      }

      const spriteCrisp = makeSprite(16, false);
      const spriteBokeh = makeSprite(32, true);

      let w = 0, h = 0, flakes = [], rafId = 0, lastTime = 0;
      let windTarget = 0, wind = 0;

      function resize() {
        const dpr = Math.min(window.devicePixelRatio || 1, 2);
        w = window.innerWidth; h = window.innerHeight;
        canvas.width = Math.floor(w * dpr); canvas.height = Math.floor(h * dpr);
        canvas.style.width = w + 'px'; canvas.style.height = h + 'px';
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      }

      function makeFlake(randomY) {
        const z = Math.random();
        const isBokeh = z > 0.72;
        const size = isBokeh ? 7 + Math.random() * 8 : 2.5 + Math.random() * 4.2;
        return {
          x: Math.random() * (w + 60) - 30,
          y: randomY ? Math.random() * h : -18 - Math.random() * 40,
          s: size,
          z,
          isBokeh,
          vy: 28 + z * 78 + Math.random() * 20, // pixels per second (dt-normalized!)
          phase: Math.random() * Math.PI * 2,
          vPhase: 0.7 + Math.random() * 1.1,
          amp: 14 + z * 28,
          a: 0.28 + z * 0.62,
        };
      }

      function initFlakes() {
        const target = Math.min(125, Math.max(70, Math.floor((w * h) / 11800)));
        flakes = Array.from({ length: target }, () => makeFlake(true));
      }

      function frame(now) {
        if (!lastTime) lastTime = now;
        const dt = Math.min(0.05, (now - lastTime) / 1000);
        lastTime = now;

        ctx.clearRect(0, 0, w, h);
        wind += (windTarget - wind) * Math.min(1, dt * 3.0);

        for (let i = 0; i < flakes.length; i++) {
          const f = flakes[i];
          f.phase += f.vPhase * dt;
          f.y += f.vy * dt;
          f.x += (Math.sin(f.phase) * f.amp + (18 + wind * 58) * (0.4 + f.z * 0.8)) * dt;

          if (f.y > h + 20) flakes[i] = makeFlake(false);
          else if (f.x > w + 36) f.x = -26;
          else if (f.x < -36) f.x = w + 26;

          ctx.globalAlpha = f.a;
          ctx.drawImage(f.isBokeh ? spriteBokeh : spriteCrisp, f.x - f.s * 0.5, f.y - f.s * 0.5, f.s, f.s);
        }
        ctx.globalAlpha = 1;
        rafId = requestAnimationFrame(frame);
      }

      window.addEventListener('pointermove', (e) => {
        windTarget = (e.clientX / Math.max(window.innerWidth, 1)) * 2 - 1;
      }, { passive: true });

      window.addEventListener('resize', () => { resize(); initFlakes(); });
      resize();
      initFlakes();
      if (rafId) cancelAnimationFrame(rafId);
      rafId = requestAnimationFrame(frame);
    })();
