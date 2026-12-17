// Data Store
let players = [];
let teams = [];
let globalLogs = [];
let pointRules = [];
let gameRules = [];

let isAuthenticated = false;
let currentETag = '';
let pollTimer = null;
let isFetching = false;

window.toggleAdminMenu = function() {
  const menu = document.getElementById('admin-header-menu');
  const icon = document.getElementById('admin-menu-icon');
  if (!menu) return;
  const isHidden = menu.classList.toggle('hidden');
  if (icon) {
    icon.className = isHidden ? 'fa-solid fa-bars text-sm' : 'fa-solid fa-xmark text-sm';
  }
};

window.closeAdminMenu = function() {
  const menu = document.getElementById('admin-header-menu');
  const icon = document.getElementById('admin-menu-icon');
  if (menu) menu.classList.add('hidden');
  if (icon) icon.className = 'fa-solid fa-bars text-sm';
};

function showLoginModal(errorText) {
  isAuthenticated = false;
  stopPolling();
  document.getElementById('login-modal').classList.remove('hidden');
  const errorMsg = document.getElementById('login-error');
  if (errorText) {
    errorMsg.textContent = errorText;
    errorMsg.classList.remove('hidden');
  } else {
    errorMsg.classList.add('hidden');
  }
}

function hideLoginModal() {
  isAuthenticated = true;
  document.getElementById('login-modal').classList.add('hidden');
  document.getElementById('login-error').classList.add('hidden');
}

function startPolling() {
  stopPolling();
  pollTimer = setInterval(() => {
    if (isAuthenticated && document.visibilityState === 'visible') {
      void fetchAdminState();
    }
  }, 5000);
}

function stopPolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function applyState(data, etag) {
  players = data.players || [];
  teams = data.teams || [];
  globalLogs = data.globalLogs || [];
  pointRules = data.pointRules || [];
  gameRules = data.gameRules || [];
  if (etag) {
    currentETag = etag;
  } else if (data.updatedAt) {
    currentETag = `"${data.updatedAt}"`;
  }
  render();
}

async function apiRequest(url, options = {}) {
  const headers = {
    'X-Requested-With': 'XMLHttpRequest',
    ...(options.headers || {})
  };
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(url, {
    ...options,
    headers,
    cache: 'no-cache',
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined
  });

  if (res.status === 401) {
    showLoginModal('セッションが切れました。再ログインしてください');
    throw new Error('Unauthorized');
  }

  let data = null;
  const contentType = res.headers.get('Content-Type') || '';
  if (contentType.includes('application/json')) {
    data = await res.json();
  }
  if (!res.ok) {
    throw new Error((data && data.error) || `エラーが発生しました (${res.status})`);
  }
  return { data, res };
}

async function fetchAdminState() {
  if (!isAuthenticated || isFetching) return;
  isFetching = true;
  try {
    const headers = {};
    if (currentETag) {
      headers['If-None-Match'] = currentETag;
    }
    const res = await fetch('/api/admin/state', { headers, cache: 'no-cache' });
    if (res.status === 304) {
      return;
    }
    if (res.status === 401) {
      showLoginModal('セッションが切れました。再ログインしてください');
      return;
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }
    const data = await res.json();
    applyState(data, res.headers.get('ETag'));
  } catch (err) {
    console.error('状態同期エラー:', err);
  } finally {
    isFetching = false;
  }
}

async function mutateAndRender(url, method, body) {
  try {
    const { data, res } = await apiRequest(url, { method, body });
    if (data) {
      applyState(data, res.headers.get('ETag'));
    }
    return data;
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      alert(err.message);
    }
    return null;
  }
}

// ログイン処理
window.handleLogin = async function(e) {
  e.preventDefault();
  const identifier = document.getElementById('login-identifier').value.trim();
  const password = document.getElementById('login-password').value;
  const errorMsg = document.getElementById('login-error');

  if (!identifier || !password) {
    errorMsg.textContent = '社員番号（または名前）とパスワードを入力してください';
    errorMsg.classList.remove('hidden');
    return;
  }

  try {
    const res = await fetch('/api/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Requested-With': 'XMLHttpRequest'
      },
      body: JSON.stringify({ identifier, password })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      errorMsg.textContent = data.error || 'ログインに失敗しました';
      errorMsg.classList.remove('hidden');
      document.getElementById('login-password').value = '';
      return;
    }

    document.getElementById('login-password').value = '';
    hideLoginModal();
    currentETag = '';
    await fetchAdminState();
    startPolling();
  } catch {
    errorMsg.textContent = '通信エラーが発生しました';
    errorMsg.classList.remove('hidden');
  }
};

window.handleLogout = async function() {
  try {
    await fetch('/api/auth/logout', {
      method: 'POST',
      headers: { 'X-Requested-With': 'XMLHttpRequest' }
    });
  } finally {
    currentETag = '';
    showLoginModal('');
  }
};

// ページ読み込み時に認証状態を確認
document.addEventListener('DOMContentLoaded', async () => {
  const params = new URLSearchParams(window.location.search);
  const hasSSOError = params.get('sso_error') === '1';
  if (hasSSOError) {
    window.history.replaceState(null, '', window.location.pathname);
  }

  try {
    const res = await fetch('/api/auth/me', { cache: 'no-cache' });
    if (res.ok) {
      hideLoginModal();
      await fetchAdminState();
      startPolling();
    } else {
      showLoginModal(hasSSOError ? 'base 経由のログインに失敗しました。管理者アカウントで再度お試しください' : '');
    }
  } catch {
    showLoginModal(hasSSOError ? 'base 経由のログインに失敗しました。管理者アカウントで再度お試しください' : '');
  }

  document.addEventListener('visibilitychange', () => {
    if (isAuthenticated && document.visibilityState === 'visible') {
      void fetchAdminState();
    }
  });
  window.addEventListener('focus', () => {
    if (isAuthenticated) {
      void fetchAdminState();
    }
  });
});

// HTMLエスケープ処理
function escapeHtml(str) {
  if (!str) return '';
  return String(str).replace(/[&<>'"]/g,
    tag => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' }[tag] || tag)
  );
}

// チームごとのTailwindカラークラス変換ヘルパー
function getTeamBadgeClass(color) {
  switch (color) {
    case 'red': return 'bg-rose-500/20 text-rose-300 border-rose-500/40';
    case 'yellow': return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
    case 'emerald': return 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40';
    case 'blue': return 'bg-blue-500/20 text-blue-300 border-blue-500/40';
    case 'purple': return 'bg-purple-500/20 text-purple-300 border-purple-500/40';
    case 'none':
    default: return 'bg-slate-700 text-slate-300 border-slate-600';
  }
}

window.switchTab = function(tab) {
  ['score', 'ranking', 'teams', 'members', 'game-rules', 'settings'].forEach(t => {
    document.getElementById(`sec-${t}`).classList.add('hidden');
    document.getElementById(`tab-${t}`).className = "py-2.5 rounded-md text-slate-400 hover:text-slate-200 transition";
  });

  document.getElementById(`sec-${tab}`).classList.remove('hidden');
  document.getElementById(`tab-${tab}`).className = "py-2.5 rounded-md bg-amber-500 text-slate-950 shadow transition";
};

window.toggleTargetType = function() {
  const isTeam = document.querySelector('input[name="target-type"]:checked').value === 'team';
  document.getElementById('target-team-box').classList.toggle('hidden', !isTeam);
  document.getElementById('target-indiv-box').classList.toggle('hidden', isTeam);

  document.getElementById('btn-group-team').classList.toggle('hidden', !isTeam);
  document.getElementById('btn-group-indiv').classList.toggle('hidden', isTeam);
};

// ゲームルールの保存（新規追加・編集共通）
window.saveGameRule = async function() {
  const idInput = document.getElementById('edit-rule-id').value;
  const title = document.getElementById('rule-title-input').value.trim();
  const desc = document.getElementById('rule-desc-input').value.trim();

  if (!title || !desc) {
    return alert('タイトルと内容の両方を入力してください。');
  }

  const ok = idInput
    ? await mutateAndRender(`/api/admin/game-rules/${encodeURIComponent(idInput)}`, 'PUT', { title, desc })
    : await mutateAndRender('/api/admin/game-rules', 'POST', { title, desc });

  if (ok) {
    cancelEditGameRule();
  }
};

// 編集モード呼び出し
window.editGameRule = function(id) {
  const rule = gameRules.find(r => r.id === id);
  if (!rule) return;

  document.getElementById('edit-rule-id').value = rule.id;
  document.getElementById('rule-title-input').value = rule.title;
  document.getElementById('rule-desc-input').value = rule.desc;

  document.getElementById('rule-form-title').textContent = 'ゲームルールの編集';
  document.getElementById('rule-submit-btn').textContent = '更新する';
  document.getElementById('rule-cancel-btn').classList.remove('hidden');
};

// 編集キャンセルの初期化
window.cancelEditGameRule = function() {
  document.getElementById('edit-rule-id').value = '';
  document.getElementById('rule-title-input').value = '';
  document.getElementById('rule-desc-input').value = '';

  document.getElementById('rule-form-title').textContent = '新規ゲームルールの追加';
  document.getElementById('rule-submit-btn').textContent = '登録する';
  document.getElementById('rule-cancel-btn').classList.add('hidden');
};

// ルール削除
window.deleteGameRule = async function(id) {
  if (confirm('このゲームルールを削除しますか？')) {
    await mutateAndRender(`/api/admin/game-rules/${encodeURIComponent(id)}`, 'DELETE');
  }
};

function render() {
  const teamSelect = document.getElementById('team-select');
  const prevSelectedTeam = teamSelect.value;
  teamSelect.innerHTML = teams.length === 0 ? '<option value="">チームがありません</option>' : '';
  teams.forEach(t => {
    const memberCount = players.filter(p => p.teamId === t.id).length;
    const opt = document.createElement('option');
    opt.value = t.id;
    opt.textContent = `${t.name} (${memberCount}名所属)`;
    teamSelect.appendChild(opt);
  });
  if (prevSelectedTeam && teams.some(t => t.id === prevSelectedTeam)) {
    teamSelect.value = prevSelectedTeam;
  }

  const indivSelect = document.getElementById('player-select');
  const prevSelectedPlayer = indivSelect.value;
  indivSelect.innerHTML = players.length === 0 ? '<option value="">部員を登録してください</option>' : '';
  players.forEach(p => {
    const team = teams.find(t => t.id === p.teamId);
    const teamName = team ? ` [${team.name}]` : ' [未所属]';
    const opt = document.createElement('option');
    opt.value = p.id;
    opt.textContent = `${p.name}${teamName} (${p.points} pt)`;
    indivSelect.appendChild(opt);
  });
  if (prevSelectedPlayer && players.some(p => p.id === prevSelectedPlayer)) {
    indivSelect.value = prevSelectedPlayer;
  }

  const teamBtnsContainer = document.getElementById('btn-group-team');
  const indivBtnsContainer = document.getElementById('btn-group-indiv');
  teamBtnsContainer.innerHTML = '';
  indivBtnsContainer.innerHTML = '';

  pointRules.forEach(rule => {
    const btn = document.createElement('button');
    btn.onclick = () => addPoint(rule.name, rule.pts);
    btn.className = "flex justify-between items-center bg-slate-700 hover:bg-slate-650 active:scale-[0.98] border border-slate-600 p-3 rounded-lg transition text-left";
    btn.innerHTML = `
      <div>
        <div class="font-bold text-sm"><i class="fa-solid ${escapeHtml(rule.icon || 'fa-circle-dot')} text-${escapeHtml(rule.color || 'amber')}-400 mr-2"></i>${escapeHtml(rule.name)}</div>
        <div class="text-xs text-slate-400">${rule.target === 'team' ? 'チームメンバー全員に付与' : '個人に付与'}</div>
      </div>
      <span class="bg-${escapeHtml(rule.color || 'amber')}-500/20 text-${escapeHtml(rule.color || 'amber')}-400 font-extrabold px-3 py-1 rounded-full text-sm">+${rule.pts} pt</span>
    `;

    if (rule.target === 'team') {
      teamBtnsContainer.appendChild(btn);
    } else {
      indivBtnsContainer.appendChild(btn);
    }
  });

  const rankingList = document.getElementById('ranking-list');
  rankingList.innerHTML = '';
  const activePlayers = players.filter(p => p.active !== false);
  document.getElementById('total-players-count').textContent = `参加者: ${activePlayers.length}名`;

  const displayPlayers = players.filter(
    p => p.active !== false || (Number(p.points) || 0) !== 0
  );

  if (displayPlayers.length === 0) {
    rankingList.innerHTML = '<div class="text-center text-slate-500 py-8 text-sm">表示対象の部員がいません</div>';
  } else {
    const sorted = [...displayPlayers].sort((a, b) => (Number(b.points) || 0) - (Number(a.points) || 0));
    let currentRank = 1;

    sorted.forEach((p, idx) => {
      const pts = Number(p.points) || 0;
      const prevPts = idx > 0 ? (Number(sorted[idx - 1].points) || 0) : pts;
      if (idx > 0 && pts < prevPts) {
        currentRank = idx + 1;
      }

      let rankBadge = `<span class="w-6 h-6 rounded-full bg-slate-700 text-slate-300 font-bold text-xs flex items-center justify-center">${currentRank}</span>`;
      if (currentRank === 1) rankBadge = `<span class="w-6 h-6 rounded-full bg-amber-400 text-slate-950 font-black text-xs flex items-center justify-center shadow">1</span>`;
      if (currentRank === 2) rankBadge = `<span class="w-6 h-6 rounded-full bg-slate-300 text-slate-950 font-black text-xs flex items-center justify-center shadow">2</span>`;
      if (currentRank === 3) rankBadge = `<span class="w-6 h-6 rounded-full bg-amber-700 text-amber-100 font-black text-xs flex items-center justify-center shadow">3</span>`;

      const team = teams.find(t => t.id === p.teamId);
      const badgeClass = team ? getTeamBadgeClass(team.color) : 'bg-slate-700 text-slate-300 border-slate-600';
      const teamLabel = team ? `<span class="text-[10px] border px-2 py-0.5 rounded-full ${badgeClass} ml-1.5 font-bold">${escapeHtml(team.name)}</span>` : '';

      const card = document.createElement('div');
      card.className = "bg-slate-800 border border-slate-700 rounded-xl p-3 flex items-center justify-between";
      card.innerHTML = `
        <div class="flex items-center space-x-2">
          ${rankBadge}
          <span class="font-bold text-sm text-slate-100">${escapeHtml(p.name)}</span>
        </div>
        <div class="flex items-center space-x-2">
          ${teamLabel}
          <span class="font-black text-base text-amber-400">${p.points} <span class="text-xs font-normal text-slate-400">pt</span></span>
          <button onclick="adjustPoint('${escapeHtml(p.id)}', -5)" class="text-slate-500 hover:text-rose-400 px-1 text-xs"><i class="fa-solid fa-minus"></i></button>
          <button onclick="adjustPoint('${escapeHtml(p.id)}', 5)" class="text-slate-500 hover:text-emerald-400 px-1 text-xs"><i class="fa-solid fa-plus"></i></button>
        </div>
      `;
      rankingList.appendChild(card);
    });
  }

  const teamsContainer = document.getElementById('teams-container');
  teamsContainer.innerHTML = '';
  if (teams.length === 0) {
    teamsContainer.innerHTML = '<div class="text-slate-500 italic text-xs">チームが登録されていません</div>';
  } else {
    teams.forEach(t => {
      const teamMembers = players.filter(p => p.teamId === t.id);
      const totalLevel = teamMembers.reduce((sum, m) => sum + (parseInt(m.level, 10) || 1), 0);
      const badgeClass = getTeamBadgeClass(t.color);

      const card = document.createElement('div');
      card.className = "bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-2";

      let membersHTML = teamMembers.map(m => `
        <span class="inline-flex items-center gap-1 bg-slate-800 text-slate-200 text-xs px-2 py-1 rounded border border-slate-700">
          ${escapeHtml(m.name)} (Lv.${m.level || 1})
          <button onclick="assignTeam('${escapeHtml(m.id)}', '')" class="text-slate-500 hover:text-rose-400 ml-1"><i class="fa-solid fa-xmark"></i></button>
        </span>
      `).join(' ');

      if (teamMembers.length === 0) membersHTML = '<span class="text-slate-600 text-xs italic">所属メンバーなし</span>';

      card.innerHTML = `
        <div class="flex justify-between items-center border-b border-slate-800 pb-2">
          <span class="font-bold text-sm px-2.5 py-1 rounded-full border ${badgeClass}"><i class="fa-solid fa-users text-xs mr-1.5"></i>${escapeHtml(t.name)} (${teamMembers.length}名)</span>
          <div class="flex items-center gap-2">
            <span class="text-xs bg-slate-700 text-slate-300 border border-slate-600 px-2 py-0.5 rounded-full font-bold">Total Lv.${totalLevel}</span>
            <button onclick="deleteTeam('${escapeHtml(t.id)}')" class="text-slate-600 hover:text-rose-400 text-xs"><i class="fa-solid fa-trash"></i></button>
          </div>
        </div>
        <div class="flex flex-wrap gap-1.5 pt-1">${membersHTML}</div>
      `;
      teamsContainer.appendChild(card);
    });
  }

  const membersList = document.getElementById('members-list');
  membersList.innerHTML = '';
  if (players.length === 0) {
    membersList.innerHTML = '<div class="text-slate-500 italic text-xs">登録部員はいません</div>';
  } else {
    const roleLabelMap = {
      admin: { text: '管理者', cls: 'bg-amber-500/20 text-amber-300 border-amber-500/40' },
      regular: { text: '正部員', cls: 'bg-sky-500/20 text-sky-300 border-sky-500/40' },
      sub: { text: '準部員', cls: 'bg-indigo-500/20 text-indigo-300 border-indigo-500/40' },
      external: { text: '外部', cls: 'bg-slate-700 text-slate-300 border-slate-600' },
    };

    players.forEach(p => {
      const item = document.createElement('div');
      item.className = "flex justify-between items-center gap-2 bg-slate-900 p-2 rounded border border-slate-800 text-xs";

      const teamOptions = `<option value="">未所属</option>` + teams.map(t =>
        `<option value="${escapeHtml(t.id)}" ${p.teamId === t.id ? 'selected' : ''}>${escapeHtml(t.name)}</option>`
      ).join('');

      const isChecked = p.active !== false ? 'checked' : '';
      const isBase = p.source === 'base';

      let badgeHtml = '';
      if (isBase) {
        const rb = roleLabelMap[p.role] || { text: '部員', cls: 'bg-slate-700 text-slate-300 border-slate-600' };
        badgeHtml += `<span class="text-[10px] border px-1.5 py-0.5 rounded ${rb.cls}">${rb.text}</span>`;
        if (p.checkedInToday) {
          badgeHtml += `<span class="text-[10px] border px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border-emerald-500/40">QR済</span>`;
        }
      } else {
        badgeHtml = `<span class="text-[10px] border px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 border-purple-500/40">ゲスト</span>`;
      }

      const levelControl = isBase
        ? `<span class="bg-slate-800 border border-slate-700 text-amber-400 font-bold text-[11px] rounded px-1.5 py-0.5">Lv.${p.level || 1}</span>`
        : `<select onchange="updateLevel('${escapeHtml(p.id)}', this.value)" class="bg-slate-800 border border-slate-700 text-amber-400 font-bold text-[11px] rounded px-1.5 py-1">
            ${[1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(lvl => `<option value="${lvl}" ${(p.level || 1) === lvl ? 'selected' : ''}>Lv.${lvl}</option>`).join('')}
          </select>`;

      const actionBtn = isBase
        ? `<button type="button" onclick="openMemberDetail('${escapeHtml(p.id)}')" title="詳細" class="text-slate-400 hover:text-amber-400 transition px-1"><i class="fa-solid fa-circle-info"></i></button>`
        : `<button type="button" onclick="deleteMember('${escapeHtml(p.id)}')" title="削除" class="text-slate-500 hover:text-rose-400 transition px-1"><i class="fa-solid fa-trash"></i></button>`;

      item.innerHTML = `
        <div class="flex items-center gap-1.5 min-w-0 flex-wrap">
          <label class="flex items-center gap-1.5 cursor-pointer" title="自動振り分け対象にする">
            <input type="checkbox" ${isChecked} onchange="togglePlayerActive('${escapeHtml(p.id)}', this.checked)" class="accent-amber-500 w-3.5 h-3.5 rounded">
            <span class="font-medium truncate ${isChecked ? 'text-slate-200' : 'text-slate-500'}">${escapeHtml(p.name)}</span>
          </label>
          ${badgeHtml}
          ${levelControl}
        </div>
        <div class="flex items-center gap-1.5 shrink-0">
          <select onchange="assignTeam('${escapeHtml(p.id)}', this.value)" class="bg-slate-800 border border-slate-700 text-slate-300 text-[11px] rounded px-1.5 py-1">
            ${teamOptions}
          </select>
          ${actionBtn}
        </div>
      `;
      membersList.appendChild(item);
    });
  }

  const rulesList = document.getElementById('rules-list');
  rulesList.innerHTML = '';
  pointRules.forEach(rule => {
    const rItem = document.createElement('div');
    rItem.className = "flex justify-between items-center bg-slate-900 p-2 rounded border border-slate-800 text-xs";
    rItem.innerHTML = `
      <div class="flex items-center gap-2">
        <span class="bg-slate-800 px-1.5 py-0.5 rounded text-amber-400">${rule.target === 'team' ? 'チーム' : '個人'}</span>
        <span class="font-bold text-slate-200">${escapeHtml(rule.name)}</span>
        <span class="text-emerald-400 font-extrabold">+${rule.pts}pt</span>
      </div>
      <button onclick="deletePointRule('${escapeHtml(rule.id)}')" class="text-slate-500 hover:text-rose-400 transition"><i class="fa-solid fa-trash"></i></button>
    `;
    rulesList.appendChild(rItem);
  });

  const logsContainer = document.getElementById('recent-logs');
  logsContainer.innerHTML = '';
  if (globalLogs.length === 0) {
    logsContainer.innerHTML = '<div class="text-slate-500 italic">履歴はありません</div>';
  } else {
    globalLogs.slice(0, 5).forEach(l => {
      const logItem = document.createElement('div');
      logItem.className = "flex justify-between border-b border-slate-700/50 pb-1";
      logItem.innerHTML = `
        <span><strong class="text-amber-400">${escapeHtml(l.targetName)}</strong> : ${escapeHtml(l.reason)}</span>
        <span class="font-bold text-emerald-400">+${l.pts} pt</span>
      `;
      logsContainer.appendChild(logItem);
    });
  }

  const adminRulesList = document.getElementById('admin-game-rules-list');
  if (adminRulesList) {
    adminRulesList.innerHTML = '';
    if (gameRules.length === 0) {
      adminRulesList.innerHTML = '<div class="text-slate-500 italic text-xs">登録されたルールはありません</div>';
    } else {
      gameRules.forEach(gr => {
        const item = document.createElement('div');
        item.className = "bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-1.5";
        item.innerHTML = `
          <div class="flex justify-between items-center border-b border-slate-800 pb-1">
            <span class="font-bold text-sm text-amber-400">${escapeHtml(gr.title)}</span>
            <div class="flex items-center gap-2">
              <button onclick="editGameRule('${escapeHtml(gr.id)}')" class="text-xs text-slate-400 hover:text-amber-400"><i class="fa-solid fa-pen"></i> 編集</button>
              <button onclick="deleteGameRule('${escapeHtml(gr.id)}')" class="text-xs text-slate-500 hover:text-rose-400"><i class="fa-solid fa-trash"></i></button>
            </div>
          </div>
          <p class="text-xs text-slate-300 whitespace-pre-wrap leading-relaxed">${escapeHtml(gr.desc)}</p>
        `;
        adminRulesList.appendChild(item);
      });
    }
  }
}

window.autoAssignTeams = async function() {
  if (teams.length === 0) return alert('チームが作成されていません。先にチームを作成してください。');

  const activePlayers = players.filter(p => p.active !== false);
  if (activePlayers.length === 0) return alert('自動振り分けの対象（チェックが入っている部員）が誰もいません。');

  if (!confirm(`チェックが入っている部員（${activePlayers.length}名）を、現在のチーム（${teams.length}チーム）に自動でシャッフル＆均等振り分けますか？`)) {
    return;
  }

  const ok = await mutateAndRender('/api/admin/teams/auto-assign', 'POST');
  if (ok) {
    alert('チームの自動振り分けが完了しました！');
  }
};

window.togglePlayerActive = async function(pid, isChecked) {
  await mutateAndRender(`/api/admin/members/${encodeURIComponent(pid)}`, 'PUT', { active: isChecked });
};

window.addPoint = async function(reason, pts) {
  const targetType = document.querySelector('input[name="target-type"]:checked').value;
  const targetId = targetType === 'team'
    ? document.getElementById('team-select').value
    : document.getElementById('player-select').value;

  if (!targetId) {
    return alert(targetType === 'team' ? 'チームを選択してください' : '部員を選択してください');
  }

  await mutateAndRender('/api/admin/points/add', 'POST', { targetType, targetId, reason, pts });
};

window.adjustPoint = async function(pid, delta) {
  await mutateAndRender('/api/admin/points/adjust', 'POST', { playerId: pid, delta });
};

window.addSingleMember = async function() {
  const input = document.getElementById('new-member-name');
  const levelSelect = document.getElementById('new-member-level');
  const name = input.value.trim();
  const level = parseInt(levelSelect.value, 10) || 1;
  if (!name) return;

  const ok = await mutateAndRender('/api/admin/members', 'POST', { names: [name], level });
  if (ok) {
    input.value = '';
  }
};

window.addBulkMembers = async function() {
  const textarea = document.getElementById('bulk-members');
  const names = textarea.value.split('\n').map(n => n.trim()).filter(n => n.length > 0);
  if (names.length === 0) return;

  const ok = await mutateAndRender('/api/admin/members', 'POST', { names, level: 1 });
  if (ok) {
    textarea.value = '';
  }
};

window.deleteMember = async function(pid) {
  if (confirm('この一時ゲストを削除しますか？')) {
    await mutateAndRender(`/api/admin/members/${encodeURIComponent(pid)}`, 'DELETE');
  }
};

window.syncTodayCheckIns = async function() {
  try {
    const { data, res } = await apiRequest('/api/admin/members/sync-checkins', { method: 'POST' });
    if (data) {
      applyState(data, res.headers.get('ETag'));
      alert(`当日QR受付を反映しました（${data.syncedCount || 0}名）`);
    }
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      alert(err.message);
    }
  }
};

window.openMemberDetail = async function(pid) {
  const modal = document.getElementById('member-detail-modal');
  const titleEl = document.getElementById('detail-member-name');
  const bodyEl = document.getElementById('member-detail-body');
  if (!modal || !titleEl || !bodyEl) return;

  titleEl.textContent = '部員詳細';
  bodyEl.innerHTML = '<div class="text-slate-400 text-center py-4">読み込み中...</div>';
  modal.classList.remove('hidden');

  try {
    const { data } = await apiRequest(`/api/admin/members/${encodeURIComponent(pid)}/detail`);
    titleEl.textContent = data.name || '部員詳細';
    const roleNames = { admin: '管理者', regular: '正部員', sub: '準部員', external: '外部部員' };
    const stats = data.attendance_stats;
    const annualText = stats ? `${Number(stats.annual_rate || 0).toFixed(1)}% (${stats.annual_attended_count || 0}/${stats.annual_total_events || 0})` : '-';
    const totalText = stats ? `${Number(stats.total_rate || 0).toFixed(1)}% (${stats.total_attended_count || 0}/${stats.total_events || 0})` : '-';
    const qrText = data.today_checked_in
      ? `受付済${data.today_scanned_at ? ' (' + new Date(data.today_scanned_at).toLocaleTimeString('ja-JP', { hour: '2-digit', minute: '2-digit' }) + ')' : ''}`
      : '未受付';

    bodyEl.innerHTML = `
      <div class="grid grid-cols-2 gap-2 bg-slate-900 p-3 rounded-lg border border-slate-700">
        <span class="text-slate-400">区分</span><span class="font-bold text-right">${escapeHtml(roleNames[data.role] || data.role || '-')}</span>
        <span class="text-slate-400">社員番号</span><span class="font-mono text-right">${escapeHtml(data.employee_number || '-')}</span>
        <span class="text-slate-400">レベル</span><span class="font-bold text-amber-400 text-right">Lv.${Number(data.level) || 1}</span>
        <span class="text-slate-400">当日QR受付</span><span class="font-bold text-right ${data.today_checked_in ? 'text-emerald-400' : 'text-slate-400'}">${escapeHtml(qrText)}</span>
        <span class="text-slate-400">期別出席率</span><span class="text-right">${escapeHtml(annualText)}</span>
        <span class="text-slate-400">通算出席率</span><span class="text-right">${escapeHtml(totalText)}</span>
      </div>
    `;
  } catch (err) {
    if (err.message !== 'Unauthorized') {
      bodyEl.innerHTML = `<div class="text-rose-400 text-center py-3">${escapeHtml(err.message)}</div>`;
    }
  }
};

window.closeMemberDetail = function() {
  const modal = document.getElementById('member-detail-modal');
  if (modal) modal.classList.add('hidden');
};

window.updateLevel = async function(pid, newLevel) {
  const level = parseInt(newLevel, 10) || 1;
  await mutateAndRender(`/api/admin/members/${encodeURIComponent(pid)}`, 'PUT', { level });
};

window.addTeam = async function() {
  const input = document.getElementById('new-team-name');
  const colorSelect = document.getElementById('new-team-color');
  const name = input.value.trim();
  const color = colorSelect.value;
  if (!name) return;

  const ok = await mutateAndRender('/api/admin/teams', 'POST', { name, color });
  if (ok) {
    input.value = '';
  }
};

window.deleteTeam = async function(teamId) {
  if (confirm('このチームを削除しますか？（所属部員は未所属になります）')) {
    await mutateAndRender(`/api/admin/teams/${encodeURIComponent(teamId)}`, 'DELETE');
  }
};

window.assignTeam = async function(pid, teamId) {
  await mutateAndRender(`/api/admin/members/${encodeURIComponent(pid)}`, 'PUT', { teamId });
};

window.addPointRule = async function() {
  const target = document.getElementById('new-rule-target').value;
  const name = document.getElementById('new-rule-name').value.trim();
  const pts = parseInt(document.getElementById('new-rule-pts').value, 10);
  if (!name || isNaN(pts)) return alert('項目名とポイント数を正しく入力してください');

  const ok = await mutateAndRender('/api/admin/point-rules', 'POST', { target, name, pts });
  if (ok) {
    document.getElementById('new-rule-name').value = '';
  }
};

window.deletePointRule = async function(ruleId) {
  if (confirm('このポイント項目を削除しますか？')) {
    await mutateAndRender(`/api/admin/point-rules/${encodeURIComponent(ruleId)}`, 'DELETE');
  }
};

window.resetPointsOnly = async function() {
  if (confirm('【確認】部員データとチーム編成はそのまま維持し、全員のポイントと履歴だけを0にリセットしますか？')) {
    const ok = await mutateAndRender('/api/admin/points/reset', 'POST');
    if (ok) {
      alert('ポイントを0にリセットしました。');
    }
  }
};

document.getElementById('reset-btn').addEventListener('click', async () => {
  if (confirm('【警告】すべての登録部員、チーム、ポイントをリセットして初期状態に戻しますか？')) {
    await mutateAndRender('/api/admin/reset-all', 'POST');
  }
});
