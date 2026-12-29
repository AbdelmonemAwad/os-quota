#!/usr/local/bin/php
<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of
 * this file and every work made from it or from any part of it, whole or in excerpt: a port, a
 * translation into any human or programming language, a rewording, a restructuring or a rewrite,
 * and anything an automated system - a machine-learning model, a code or text generator - produces
 * with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * Make the firewall's alias quota_over say what Settings says (library OPNsense\Quota\Aliases): an
 * External alias while Quotas is on, none of this plugin's while it is off. Where os-xgs-npu is
 * installed, its cut list - XGS: Settings, "Cut open connections when listed" - then holds it, beside
 * the owner's own entries, which stay as they are: put there once and recorded in the
 * plugin's settings (general.cut_added), so taken out by the owner it stays out. The plugin's own read
 * cuts the connections of a host that goes over its quota, with os-xgs-npu or without it (account.py).
 *
 * Nothing is saved unless the models take every change; the configuration is saved once.
 *
 *   aliases.php            print a JSON summary; the page's Apply then reloads the filter
 *   aliases.php --remove   the plugin's alias taken out, and out of the cut list (its removal)
 */

require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\Firewall\Alias;
use OPNsense\Quota\Aliases;
use OPNsense\Quota\Quota;

function answer($result)
{
    echo json_encode($result) . "\n";
    exit(0);
}

/* config.xml kept from now until it is saved, as OPNsense's own pages keep it: a change another page saves
   meanwhile waits, and is not written over with what was read before it */
Config::getInstance()->lock();
$settings = new Quota();
$on = !in_array('--remove', $argv, true) && (string)$settings->general->enabled === '1';

$model = new Alias();
/* the text of the configuration the models above were read from, for what else names the alias. OPNsense
   has it whole: its reader waits for a save under way. Read from the file here, a save under way would give
   an empty text, in which no rule of the owner's names the alias: it would be removed, not switched off */
$config = (string)Config::getInstance();
$before = Aliases::ours($model);
$done = Aliases::reconcile($model, Aliases::references($config, $before['uuid'] ?? ''), $on);
$changes = $done['changes'];

$messages = [];
foreach ($model->performValidation() as $message) {
    $messages[] = $message->getField() . ': ' . $message->getMessage();
}
if (!empty($messages)) {
    answer(['status' => 'failed', 'changes' => [], 'errors' => $messages]);
}
if (!empty($changes)) {
    $model->serializeToConfig();
}

/* XGS: Settings' cut list, where os-xgs-npu is installed - read after the alias is in the configuration,
   so the uuid of one just added is known to its relation field */
$cut = ['xgs' => false, 'changed' => false, 'listed' => false];
$recorded = false;
if (class_exists('OPNsense\XGS\XGS')) {
    $xgs = new \OPNsense\XGS\XGS();
    $node = $xgs->getNodeByReference('general.cut_lists');
    if ($node !== null) {
        $cut['xgs'] = true;
        $now = Aliases::ours($model);
        $uuid = $now['uuid'] ?? ($before['uuid'] ?? null);
        $current = array_values(array_filter(explode(',', (string)$node)));
        /* what the plugin put in the cut list itself: taken out by the owner, it is not put back */
        $added = array_values(array_filter(explode(',', (string)$settings->general->cut_added)));
        [$after, $record] = Aliases::cutLists($current, $uuid, $now !== null && $now['enabled'], $added);
        if ($record !== $added) {
            $settings->general->cut_added = implode(',', $record);
            $refused = [];
            foreach ($settings->performValidation() as $message) {
                $refused[] = $message->getField() . ': ' . $message->getMessage();
            }
            if (!empty($refused)) {
                answer(['status' => 'failed', 'changes' => [], 'errors' => $refused]);
            }
            $settings->serializeToConfig();
            $recorded = true;
        }
        if ($after !== $current) {
            $node->setValue(implode(',', $after));
            $refused = [];
            foreach ($xgs->performValidation() as $message) {
                $refused[] = $message->getField() . ': ' . $message->getMessage();
            }
            if (!empty($refused)) {
                answer(['status' => 'failed', 'changes' => [], 'errors' => $refused]);
            }
            $xgs->serializeToConfig();
            $cut['changed'] = true;
            $changes[] = 'XGS: Settings, cut open connections when listed: ' .
                (in_array($uuid, $after, true) ? 'quota_over added' : 'quota_over taken out');
        }
        $cut['listed'] = $uuid !== null && in_array($uuid, $after, true);
    }
}

if (!empty($changes) || $recorded) {
    Config::getInstance()->save();
}
answer(['status' => 'ok', 'enabled' => $on, 'changes' => $changes, 'notes' => $done['notes'], 'cut' => $cut]);
