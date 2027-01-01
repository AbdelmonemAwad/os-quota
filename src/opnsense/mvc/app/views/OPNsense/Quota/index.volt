{#
 # SPDX-License-Identifier: BSD-2-Clause
 # Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 # Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of
 # this file and every work made from it or from any part of it, whole or in excerpt: a port, a
 # translation into any human or programming language, a rewording, a restructuring or a rewrite,
 # and anything an automated system - a machine-learning model, a code or text generator - produces
 # with this file or any part of it as its input. Each such work keeps these lines and the
 # BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 # rewording these lines, or presenting such a work without them, infringes the author's copyright.
 #
 # Firewall: Quotas (XGS: Quotas when os-xgs-npu is installed) - a quota for each host, or for a user or a
 # group of os-useridentity, by volume and by minutes of use on a cycle from a chosen start day, counted
 # from pf's states, what each used this cycle, and the settings (Near the limit, the alerts).
 #}

<style>
    /* KIT-CSS-BEGIN */
    .xgs-cards { display: flex; flex-wrap: wrap; gap: 12px; padding: 15px; }
    .xgs-cards.xgs-top { padding: 0 0 15px; }
    .xgs-card { flex: 1 1 200px; min-width: 190px; border: 1px solid rgba(128, 128, 128, 0.25);
                border-inline-start: 4px solid #9e9e9e; border-radius: 3px; padding: 10px 14px;
                background-color: rgba(128, 128, 128, 0.04); }
    .xgs-card.ok { border-inline-start-color: #5cb85c; }
    .xgs-card.warn { border-inline-start-color: #f0ad4e; }
    .xgs-card.bad { border-inline-start-color: #d9534f; }
    .xgs-card .k { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; opacity: 0.6; }
    .xgs-card .v { font-size: 19px; font-weight: 600; line-height: 1.3; margin: 2px 0; }
    .xgs-card .s { font-size: 12px; opacity: 0.7; }
    .xgs-card .fa { opacity: 0.35; float: inline-end; font-size: 18px; margin-top: 2px; }
    .xgs-head { padding-top: 5px; padding-bottom: 5px; font-size: 16px; }
    /* KIT-CSS-END */
    /* A grid whose columns fill the width shows a one-pixel sideways bar when no vertical one takes
       the difference; wide screens never need to scroll it sideways. */
    @media (min-width: 768px) {
        #grid-quotas .tabulator-tableholder { overflow-x: hidden; }
    }
    /* On a phone the cycle's words were cut in their field, while the column for a field's message took more
       than a third of the width, empty. */
    @media (max-width: 767px) {
        #frm_DialogQuota col:nth-child(1) { width: 34% !important; }
        #frm_DialogQuota col:nth-child(2) { width: 52% !important; }
        #frm_DialogQuota col:nth-child(3) { width: 14% !important; }
        #frm_DialogQuota .filter-option-inner-inner { white-space: normal; }
    }
    .qt-note { padding: 0 15px 10px; }
    .qt-foot { padding: 0 15px 15px; }
    .qt-quiet > span { display: block; }
    /* the tab's one line of context; the full help switch at the end of the line */
    .qt-bar { padding: 10px 15px; }
    .qt-bar .pull-right > * { margin-inline-start: 6px; }
</style>

<script>
    $(document).ready(function () {
        /* KIT-JS-BEGIN */
        /* A string as OPNsense's API and Volt's lang._() hand it over - escaped - made plain for .text(). */
        function plain(value) {
            return $('<textarea/>').html(value === null || value === undefined ? '' : String(value)).text();
        }

        /* One card: cls '' (grey, no judgement), 'ok', 'warn' or 'bad'; icon a Font Awesome name. */
        function card(cls, icon, key, value, sub) {
            return $('<div class="xgs-card"/>').addClass(cls)
                .append($('<i class="fa"/>').addClass(icon))
                .append($('<div class="k"/>').text(plain(key)))
                .append($('<div class="v"/>').text(plain(value)))
                .append($('<div class="s"/>').text(plain(sub || ' ')));
        }

        /* Until the first reading: the same cards, their keys, and an ellipsis for every value. */
        function cards_wait(target, keys) {
            $(target).empty();
            $.each(keys, function (i, key) {
                $(target).append(card('', 'fa-ellipsis-h', key, '…', ''));
            });
        }

        /* The selected tab kept in the address, as on OPNsense's own tabbed pages. */
        function keep_tab() {
            if (window.location.hash !== '') {
                $('a[href="' + window.location.hash + '"]').tab('show');
            }
            $('.nav-tabs a').on('shown.bs.tab', function (e) {
                history.pushState(null, null, e.target.hash);
            });
        }
        /* KIT-JS-END */

        /* the last status read, and each quota's use of this cycle by its row's uuid */
        let status = null;
        let use = {};

        const states = {
            'over': "{{ lang._('over its quota') }}",
            'near': "{{ lang._('near the limit') }}",
            'under': "{{ lang._('under the limit') }}",
            'off': "{{ lang._('off') }}",
            'waiting': "{{ lang._('counted from the next read') }}",
            'own': "{{ lang._('an address of the firewall: never counted') }}",
            'unreadable': "{{ lang._('the host cannot be read') }}",
            'gone': "{{ lang._('not found in User Identity') }}"
        };
        const reasons = {
            'volume': "{{ lang._('volume') }}",
            'time': "{{ lang._('time') }}"
        };

        function count(n) {
            return n === null || n === undefined || n === '' ? '-' : Number(n).toLocaleString();
        }

        /* a time as the browser writes it, kept whole by the two marks around it, from the side its own letters say:
           on a page written from right to left what stood behind it was drawn before its AM or PM */
        function when(ts) {
            return ts ? '\u2068' + new Date(ts * 1000).toLocaleString() + '\u2069' : '-';
        }

        /* a value in letters of its own, kept whole there too: "2.3 GB / 5.0 GB" stood as "GB / 5.0 GB 2.3" */
        function ltr(text) {
            return '\u2066' + text + '\u2069';
        }

        /* bytes as the quotas count them: 1 KB = 1,000 bytes, 1 MB = 1,000 KB, as the Volume field */
        function size(n) {
            const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
            let v = Number(n) || 0, i = 0;
            while (v >= 1000 && i < units.length - 1) {
                v /= 1000;
                i++;
            }
            return (i === 0 ? String(v) : v.toFixed(v >= 100 ? 0 : 1)) + ' ' + units[i];
        }

        function share(used, limit) {
            return limit ? Math.floor(used * 100 / limit) + ' %' : '';
        }

        /*
         * Four cards: the hosts over a quota, those near one, what the quotas counted in their
         * cycles, and the last error. A fifth where os-xgs-npu is installed and does not give pf the
         * hardware's counts: then a connection in hardware is counted for its first packets only.
         */
        function draw(data) {
            status = data;
            use = {};
            $.each((data && data.quotas) || [], function (i, q) {
                use[q.uuid] = q;
            });
            const $cards = $('#qt-cards').empty();
            if (!data || !data.quotas) {
                $cards.append(card('bad', 'fa-hourglass-half', "{{ lang._('Quotas') }}", "{{ lang._('Status could not be read.') }}",
                    data && data.error ? data.error.message : ''));
                return;
            }
            const c = data.counts || {};
            const on = !!data.enabled;
            const last = data.last || {};
            const alias = data.alias;
            /* a host over its quota is blocked only through the plugin's own alias, on and External: without
               it the line below the cards, or the last error, says that none is */
            const blocks = !!alias && alias.ours && alias.enabled && alias.external;
            $cards.append(card(!on ? '' : (c.over ? 'bad' : 'ok'), 'fa-ban', "{{ lang._('Over quota') }}",
                on ? count(c.over) : "{{ lang._('off') }}",
                on ? (c.over && blocks ? "{{ lang._('blocked until their cycle starts again') }}" :
                    count(c.quotas) + ' ' + "{{ lang._('quotas counted') }}") : "{{ lang._('nothing is counted or blocked') }}"));
            $cards.append(card(on && c.near ? 'warn' : '', 'fa-hourglass-half', "{{ lang._('Near the limit') }}",
                on ? count(c.near) : '-', data.near_percent + ' % ' + "{{ lang._('or more of a quota') }}"));
            $cards.append(card('', 'fa-bar-chart', "{{ lang._('Counted this cycle') }}", size(c.used),
                last.at ? "{{ lang._('last read') }}" + ' ' + when(last.at) + ' · ' + count(last.connections) + ' ' +
                    "{{ lang._('connections') }}" : "{{ lang._('not read yet') }}"));
            const error = data.error || null;
            $cards.append(card(error ? 'warn' : '', 'fa-exclamation-triangle', "{{ lang._('Last error') }}",
                error ? when(error.at) : "{{ lang._('none') }}", error ? error.message : ''));
            if (data.project && data.count_to_pf === false) {
                $cards.append(card('bad', 'fa-microchip', "{{ lang._('Hardware traffic') }}", "{{ lang._('not counted') }}",
                    "{{ lang._('XGS: Settings, Count hardware traffic in pf, is off: a connection in hardware is counted for its first packets only - 0.001 % of a 4.1 GB transfer in the lab.') }}"));
            }

            /* the plugin's alias, not in XGS: Settings' cut list: taken out by the owner (recorded), when
               nothing is cut, or not put there yet - os-xgs-npu installed since the last Apply - when the
               read that blocks a host cuts all the same */
            const unlisted = on && !!data.project && !!alias && alias.ours && !data.cut_listed;
            $('#qt-off').toggle(!on);
            $('#qt-project').toggle(on && !!data.project && !unlisted && data.cut_in_hardware !== false);
            $('#qt-project-pf').toggle(on && !!data.project && !unlisted && data.cut_in_hardware === false);
            $('#qt-alone').toggle(on && !data.project);
            $('#qt-backup').toggle(on && data.role === 'backup');
            $('#qt-unlisted').toggle(unlisted && !!data.cut_recorded);
            $('#qt-unlisted-new').toggle(unlisted && !data.cut_recorded);
            $('#qt-noalias').toggle(on && !alias);
            $('#qt-notours').toggle(on && !!alias && !alias.ours);
            $('#qt-noidentity').toggle(on && !!data.people && !data.identity);
            $('#qt-noreport').toggle(on && !!data.alerts && !data.netreport);
        }

        /* the dialog shows the field of what a quota is for, and the start day of its cycle */
        function dialog_rows() {
            const kind = $('#quota\\.kind').val() || 'host';
            const cycle = $('#quota\\.cycle').val() || 'day';
            $('#row_quota\\.host').toggle(kind === 'host');
            $('#row_quota\\.identity_user').toggle(kind === 'user');
            $('#row_quota\\.identity_group').toggle(kind === 'group');
            $('#row_quota\\.week_day').toggle(cycle === 'week');
            $('#row_quota\\.month_day').toggle(cycle === 'month');
        }
        $('#quota\\.kind').on('change', dialog_rows);
        $('#quota\\.cycle').on('change', dialog_rows);
        /* and as the dialog opens with a row's values */
        $('#DialogQuota').on('shown.bs.modal', dialog_rows);

        function refresh() {
            ajaxGet('/api/quota/service/status', {}, function (data) {
                draw(data);
                $('#grid-quotas').bootgrid('reload');
            });
        }

        /* the line beside a grid that says why it is empty, shown only while it is */
        function empty_line(target, empty, text) {
            $(target).text(plain(text)).toggle(!!empty);
        }

        /* the same line decided from the grid's own answer each time it loads - after an add or a delete
           too - and not shown when a search phrase found nothing, or when the answer is not a list of rows
           (a call that failed) */
        function empty_by_grid(target, text) {
            let phrase = '';
            return {
                requestHandler: function (request) {
                    phrase = request && request.searchPhrase ? String(request.searchPhrase) : '';
                    return request;
                },
                responseHandler: function (response) {
                    const rows = response && Array.isArray(response.rows) ? response.rows : null;
                    empty_line(target, !phrase && rows !== null && !rows.length, text);
                    return response;
                }
            };
        }

        /* The grid's rows are built by the API controller; the API escapes what it returns, so nothing here
           escapes it again. What each host used comes from the last status read. */
        $('#grid-quotas').UIBootgrid({
            search: '/api/quota/settings/search_quotas',
            get: '/api/quota/settings/get_quota/',
            set: '/api/quota/settings/set_quota/',
            add: '/api/quota/settings/add_quota/',
            del: '/api/quota/settings/del_quota/',
            toggle: '/api/quota/settings/toggle_quota/',
            commands: {
                reset: {
                    method: function () {
                        const uuid = $(this).data('row-id');
                        BootstrapDialog.confirm({
                            title: "{{ lang._('Reset the count') }}",
                            message: "{{ lang._('This quota\'s count of this cycle goes back to nothing now, and its host passes again if it was blocked.') }}",
                            type: BootstrapDialog.TYPE_WARNING,
                            btnOKLabel: "{{ lang._('Reset') }}",
                            callback: function (yes) {
                                if (yes) {
                                    ajaxCall('/api/quota/service/reset/' + uuid, {}, function (data) {
                                        /* done where the answer says what was reset: another read still running,
                                           or a config.xml that cannot be read, leaves the count as it is */
                                        const done = !!data && Array.isArray(data.reset);
                                        $('#qt-reset-result').text(plain(done ? '' : (data && (data.error || data.message)) ||
                                            "{{ lang._('No answer could be read.') }}")).toggle(!done);
                                        refresh();
                                    });
                                }
                            }
                        });
                    },
                    classname: 'fa fa-fw fa-undo',
                    title: "{{ lang._('Reset the count') }}",
                    sequence: 300
                }
            },
            options: Object.assign(empty_by_grid('#qt-quotas-empty', "{{ lang._('No quota yet: add one with the + button, then Apply.') }}"), {
                formatters: {
                    host: function (column, row) {
                        const q = use[row.uuid];
                        const applies = q ? q.applies : 'host';
                        if (applies === 'user' || applies === 'group') {
                            const icon = applies === 'user' ? 'fa-user' : 'fa-users';
                            const label = applies === 'user' ? row.identity_user : row.identity_group;
                            let out = '<i class="fa fa-fw ' + icon + '"></i> ' + (label || q.host || '-');
                            if (q.state === 'gone') {
                                return out;
                            }
                            return out + ' <span class="text-muted">' + (q.addresses.length ?
                                '<span dir="ltr">' + q.addresses.join(', ') + '</span>' : "{{ lang._('no address seen') }}") + '</span>';
                        }
                        let out = '<span dir="ltr">' + row.host + '</span>';
                        if (q && q.kind === 'mac') {
                            out += ' <span class="text-muted">' + (q.addresses.length ?
                                '<span dir="ltr">' + q.addresses.join(', ') + '</span>' : "{{ lang._('no address seen') }}") + '</span>';
                        }
                        return out;
                    },
                    volume: function (column, row) {
                        if (!row.volume) {
                            return '<span class="text-muted">-</span>';
                        }
                        const limit = Number(row.volume) * 1000000;
                        const q = use[row.uuid];
                        if (!q) {
                            return ltr(size(limit));
                        }
                        return ltr(size(q.used) + ' / ' + size(limit)) + ' <span class="text-muted">' + share(q.used, limit) + '</span>';
                    },
                    minutes: function (column, row) {
                        if (!row.minutes) {
                            return '<span class="text-muted">-</span>';
                        }
                        const q = use[row.uuid];
                        /* the number stands in the sentence: in Arabic the word behind "49 / 180" is not that of a few */
                        return "{{ lang._('%d minutes') }}".replace('%d', function () {
                            return ltr((q ? count(q.minutes) + ' / ' : '') + count(row.minutes));
                        });
                    },
                    cycle: function (column, row) {
                        const q = use[row.uuid];
                        let start = '';
                        if (q && q.cycle === 'week') {
                            start = ' · ' + (row['%week_day'] || row.week_day);
                        } else if (q && q.cycle === 'month') {
                            start = ' · ' + "{{ lang._('day') }}" + ' ' + row.month_day;
                        }
                        /* an option's own words stand in '%cycle' on OPNsense 26.7, and 'week' in cycle: the grid read "week · 1" */
                        return (row['%cycle'] || row.cycle) + start + (q && q.end ? ' <span class="text-muted">' +
                            "{{ lang._('until') }}" + ' ' + when(q.end) + '</span>' : '');
                    },
                    state: function (column, row) {
                        const q = use[row.uuid];
                        if (!status || !status.enabled || !q) {
                            return '<span class="text-muted">' + states.off + '</span>';
                        }
                        if (q.state === 'over') {
                            const why = $.map(q.why || [], function (w) {
                                return reasons[w] || w;
                            }).join(', ');
                            return '<span class="text-danger">' + states.over + (why ? ' (' + why + ')' : '') + '</span> ' +
                                '<span class="text-muted">' + "{{ lang._('since') }}" + ' ' + when(q.over_at) + '</span>';
                        }
                        const cls = {'near': 'text-warning', 'own': 'text-warning', 'unreadable': 'text-danger',
                            'gone': 'text-danger'}[q.state] || 'text-muted';
                        return '<span class="' + cls + '">' + (states[q.state] || q.state) + '</span>' +
                            (q.state === 'near' ? ' <span class="text-muted">' + q.percent + ' %</span>' : '');
                    }
                }
            })
        });

        /* the cards, and the grid */
        $('#refreshAct').click(function () {
            refresh();
        });

        /* Apply: the alias, the filter and a read (reconfigure); from Settings the settings saved first */
        function apply($button, $progress, $result, save) {
            $button.prop('disabled', true);
            $progress.addClass('fa fa-spinner fa-pulse');
            const done = function () {
                $progress.removeClass('fa fa-spinner fa-pulse');
                $button.prop('disabled', false);
            };
            const go = function () {
                ajaxCall('/api/quota/service/reconfigure', {}, function (data) {
                    done();
                    const ok = !!data && data.status === 'ok';
                    const lines = (data && data.error ? [data.error] : []).concat(data && data.changes ? data.changes : [])
                        .concat(data && data.notes ? data.notes : []).concat(data && data.errors ? data.errors : []);
                    $result.attr('class', ok ? 'text-muted' : 'alert alert-danger')
                        .text(plain(lines.length ? lines.join(' · ') : (ok ? "{{ lang._('Nothing to change in the alias.') }}" :
                            "{{ lang._('No answer could be read.') }}"))).show();
                    refresh();
                });
            };
            if (save) {
                saveFormToEndpoint('/api/quota/settings/set', 'frm_general', go, false, done);
            } else {
                go();
            }
        }

        mapDataToFormUI({'frm_general': '/api/quota/settings/get'}).done(function () {
            $('.selectpicker').selectpicker('refresh');
        });
        $('#applyAct').click(function () {
            apply($(this), $('#frm_general_progress'), $('#qt-result'), true);
        });
        $('#applyQuotasAct').click(function () {
            apply($(this), $('#qt-quotas-progress'), $('#qt-quotas-result'), false);
        });

        cards_wait('#qt-cards', ["{{ lang._('Over quota') }}", "{{ lang._('Near the limit') }}", "{{ lang._('Counted this cycle') }}",
            "{{ lang._('Last error') }}"]);
        refresh();
        keep_tab();
    });
</script>

<div class="xgs-cards xgs-top" id="qt-cards"></div>
<div class="text-muted clearfix qt-quiet" style="padding: 0 0 10px;">
    <button id="refreshAct" class="btn btn-default btn-xs pull-right" type="button" title="{{ lang._('Refresh') }}"><i class="fa fa-fw fa-refresh"></i></button>
    <span id="qt-off" style="display: none;">{{ lang._('Quotas is off: nothing is counted and no host is blocked.') }}</span>
    {# how a host over its quota is cut, with os-xgs-npu or without, is an explanation: shown with full help, the one that holds here #}
    <span id="qt-project" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('os-xgs-npu is installed: a connection in hardware is counted through its pf states, and a host that goes over its quota has its open connections cut at the read that blocks it, in hardware first.') }}</span></span>
    <span id="qt-project-pf" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('os-xgs-npu is installed: a connection in hardware is counted through its pf states, and a host that goes over its quota has its open connections cut at the read that blocks it.') }}</span></span>
    <span id="qt-alone" style="display: none;"><span class="hidden" data-for="help_for_page">{{ lang._('Without os-xgs-npu pf alone carries the traffic: a host that goes over its quota has its open connections cut at once.') }}</span></span>
    <span id="qt-backup" class="text-warning" style="display: none;">{{ lang._('This firewall is a CARP backup: the master counts and blocks, and nothing is counted here.') }}</span>
    <span id="qt-unlisted" class="text-warning" style="display: none;">{{ lang._('quota_over is not in the cut list of XGS: Settings: a host that goes over its quota keeps the connections it has open.') }}</span>
    <span id="qt-unlisted-new" class="text-warning" style="display: none;">{{ lang._('quota_over is not in the cut list of XGS: Settings yet - Apply puts it there. A host that goes over its quota has its open connections cut all the same, at the read that blocks it.') }}</span>
    <span id="qt-noalias" class="text-warning" style="display: none;">{{ lang._('The alias quota_over is not made yet: Apply makes it. Until then no host is blocked.') }}</span>
    <span id="qt-notours" class="text-warning" style="display: none;">{{ lang._('An alias named quota_over that is not this plugin\'s is in Firewall: Aliases: no host is blocked until it is renamed.') }}</span>
    <span id="qt-noidentity" class="text-warning" style="display: none;">{{ lang._('os-useridentity is not installed: a quota for a user or a group counts nothing and blocks nothing without it.') }}</span>
    <span id="qt-noreport" style="display: none;">{{ lang._('Alerts go through os-netreport, which is not installed: no alert is sent.') }}</span>
</div>

<ul class="nav nav-tabs" data-tabs="tabs" id="maintabs">
    <li class="active"><a data-toggle="tab" href="#quotas">{{ lang._('Quotas') }}</a></li>
    <li><a data-toggle="tab" href="#settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="tab-content content-box">
    <div id="quotas" class="tab-pane active">
        <div class="qt-bar clearfix">
            <span class="pull-right">
                <span><i class="fa fa-info-circle fa-sm fa-fw text-primary"></i> <small>{{ lang._('full help') }}</small> <a href="#"><i class="fa fa-toggle-off fa-fw text-danger" id="show_all_help_quotas"></i></a></span>
            </span>
            <span class="text-muted">{{ lang._('A quota of volume or time for each host, user or group, and what it has used this cycle.') }}</span>
        </div>
        <table id="grid-quotas" class="table table-condensed table-hover table-striped" data-editDialog="DialogQuota">
            <thead>
                <tr>
                    <th data-column-id="uuid" data-type="string" data-identifier="true" data-visible="false">{{ lang._('ID') }}</th>
                    <th data-column-id="enabled" data-width="6em" data-type="boolean" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                    <th data-column-id="host" data-type="string" data-formatter="host">{{ lang._('Applies to') }}</th>
                    <th data-column-id="description" data-type="string">{{ lang._('Description') }}</th>
                    <th data-column-id="volume" data-type="string" data-formatter="volume" data-sortable="false">{{ lang._('Volume') }}</th>
                    <th data-column-id="minutes" data-type="string" data-formatter="minutes" data-sortable="false">{{ lang._('Time') }}</th>
                    <th data-column-id="cycle" data-type="string" data-formatter="cycle">{{ lang._('Cycle') }}</th>
                    <th data-column-id="state" data-type="string" data-formatter="state" data-sortable="false">{{ lang._('This cycle') }}</th>
                    <th data-column-id="commands" data-width="9em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
                </tr>
            </thead>
            <tbody></tbody>
            <tfoot>
                <tr>
                    <td></td>
                    <td>
                        <button data-action="add" type="button" class="btn btn-xs btn-primary"><span class="fa fa-plus fa-fw"></span></button>
                        <button data-action="deleteSelected" type="button" class="btn btn-xs btn-default"><span class="fa fa-trash-o fa-fw"></span></button>
                    </td>
                </tr>
            </tfoot>
        </table>
        <div id="qt-quotas-empty" class="text-muted qt-note" style="display: none;"></div>
        <div class="hidden text-muted qt-note" data-for="help_for_quotas">
            {{ lang._('Each host is counted from pf\'s states once a minute: every byte of its connections, to and from the firewall itself too, and what the coprocessor forwards where os-xgs-npu gives pf its counts. A host goes past its limit by what it moves before the read that blocks it and cuts its open connections: up to a minute of its traffic - measured, 11.3 GB past a 500 MB quota at 4 Gbit/s on an XGS 3300, the read 22 s after the limit. Over its quota it is blocked until its cycle starts again or its count is reset here; DNS and the web GUI on the firewall stay as the anti-lockout rule and the owner\'s own rules make them, and what a port forward with a Pass filter rule lets in is not blocked.') }}
        </div>
        <div class="hidden text-muted qt-note" data-for="help_for_quotas">
            {{ lang._('A user\'s or a group\'s quota counts the addresses User Identity maps to it at each read, all of them together: an address is counted for the user it was mapped to then, so the count is as right as that map.') }}
        </div>
        <div class="text-muted qt-note">
            {{ lang._('Changes here are counted from the next minute\'s read, or at once with Apply.') }}
        </div>
        <div class="qt-foot">
            <button id="applyQuotasAct" class="btn btn-primary" type="button"><b>{{ lang._('Apply') }}</b> <i id="qt-quotas-progress"></i></button>
            <div id="qt-quotas-result" style="display: none; padding-top: 10px;"></div>
            <div id="qt-reset-result" class="alert alert-danger" role="alert" style="display: none; margin-top: 10px;"></div>
        </div>
    </div>
    <div id="settings" class="tab-pane">
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general', 'apply_btn_id': 'applyAct']) }}
        <div style="padding: 0 15px 15px;"><div id="qt-result" style="display: none;"></div></div>
    </div>
</div>

{{ partial("layout_partials/base_dialog", ['fields': formDialogQuota, 'id': 'DialogQuota', 'label': lang._('Edit quota')]) }}
{{ partial("OPNsense/Quota/credit") }}
