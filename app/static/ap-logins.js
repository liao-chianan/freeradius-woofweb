(function () {
    'use strict';
    // AP 管理頁：每台 AP 的「登入成功」「登入失敗」對話框
    var BASE = document.body.dataset.base || '';
    var box = document.getElementById('ap-logins-dialog');
    if (!box) { return; }
    var $ = function (id) { return document.getElementById(id); };
    var COLUMNS = {
        ok: [{ title: '登入時間', key: 'time', className: 'nowrap' },
             { title: '方式', key: 'method', className: 'nowrap' },
             { title: '裝置 MAC', key: 'mac', className: 'mono' },
             { title: '帳號／裝置名稱', key: 'account' },
             { title: 'SSID', key: 'ssid' },
             { title: '要求認證的 IP', key: 'ip', className: 'mono' }],
        fail: [{ title: '時間', key: 'time', className: 'nowrap' },
               { title: '裝置 MAC', key: 'mac', className: 'mono' },
               { title: '帳號', key: 'account' },
               { title: 'SSID', key: 'ssid' },
               { title: '原因', key: 'reason', title_key: 'detail' },
               { title: '要求認證的 IP', key: 'ip', className: 'mono' }]
    };
    var request = 0;

    function cell(row, tag, text, className, title) {
        var c = document.createElement(tag);
        c.textContent = text;
        if (className) { c.className = className; }
        if (title) { c.title = title; }
        row.appendChild(c);
    }

    function failed(text) {
        $('ap-logins-error').textContent = text;
        $('ap-logins-error').hidden = false;
        $('ap-logins-note').textContent = '';
        $('ap-logins-summary').textContent = '';
    }

    function show(mac, kind) {
        var columns = COLUMNS[kind];
        var head = $('ap-logins-head');
        var body = $('ap-logins-rows');
        var id = ++request;
        $('ap-logins-title').textContent = kind === 'ok' ? '登入成功紀錄' : '登入失敗紀錄';
        $('ap-logins-device').textContent = '';
        head.textContent = '';
        var headRow = head.insertRow();
        columns.forEach(function (column) { cell(headRow, 'th', column.title); });
        body.textContent = '';
        $('ap-logins-summary').textContent = '讀取中…';
        $('ap-logins-note').textContent = '';
        $('ap-logins-error').hidden = true;
        $('ap-logins-empty').hidden = true;
        $('ap-logins-wrap').hidden = true;
        $('ap-logins-failures').hidden = true;
        if (!box.open) { box.showModal(); }
        fetch(BASE + '/ap/logins?' + new URLSearchParams({ mac: mac, kind: kind }), { credentials: 'same-origin' }).then(function (res) {
            var type = res.headers.get('content-type') || '';
            if (res.redirected || type.indexOf('application/json') === -1) {
                location.href = BASE + '/login';
                throw new Error('login required');
            }
            return res.json();
        }).then(function (data) {
            if (id !== request) { return; }
            if (!data.ok) { failed(data.errors.join('、')); return; }
            $('ap-logins-device').textContent = data.name + '（' + data.ip + '，' + data.mac + '）';
            data.rows.forEach(function (item) {
                var tr = body.insertRow();
                columns.forEach(function (column) {
                    var text = item[column.key] || (column.key === 'account' || column.key === 'method' ? '' : '未記錄');
                    if (column.key === 'account' && text && item.method && kind === 'fail') { text += '（' + item.method + '）'; }
                    cell(tr, 'td', text, column.className, column.title_key ? item[column.title_key] : '');
                });
            });
            var what = kind === 'ok' ? '成功' : '失敗';
            $('ap-logins-summary').textContent = '共 ' + data.total + ' 筆' + what + '紀錄（最近 24 小時 ' + data.recent + ' 筆），' + data.devices + ' 台裝置。'
                + (data.total > data.rows.length ? '只列出最近 ' + data.rows.length + ' 筆。' : '');
            $('ap-logins-empty').textContent = '目前沒有登入' + what + '的紀錄';
            $('ap-logins-wrap').hidden = data.rows.length === 0;
            $('ap-logins-empty').hidden = data.rows.length !== 0;
            $('ap-logins-note').textContent = data.note;
            if (kind === 'fail') {
                $('ap-logins-failures').href = data.failures_url;
                $('ap-logins-failures').hidden = false;
            }
        }).catch(function (err) {
            if (id === request && err.message !== 'login required') { failed('讀取失敗，請稍後再試'); }
        });
    }

    document.addEventListener('click', function (event) {
        var button = event.target.closest('.js-ap-logins');
        if (button) { show(button.dataset.mac, button.dataset.kind); }
    });
}());
