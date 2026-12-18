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
 */

namespace OPNsense\Quota;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

class Quota extends BaseModel
{
    /* the longest a cycle can be, in minutes: a time quota longer than its cycle would never be reached */
    const CYCLE_MINUTES = ['day' => 1440, 'week' => 10080, 'month' => 44640];

    /* the field that names what a row is for, by its kind */
    const KIND_FIELDS = ['host' => 'host', 'user' => 'identity_user', 'group' => 'identity_group'];

    /**
     * Beside each field's own checks, for each quota row: what it is for named - a host one address or
     * one MAC that can be a device's (library Host), or a user or a group of User Identity (whose own
     * field checks it is one) - at least one limit - volume or minutes - and minutes no more than its
     * cycle holds. Each said on the field it is about, so the dialog shows it where it belongs.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        foreach ($this->quotas->quota->iterateItems() as $uuid => $row) {
            $at = 'quotas.quota.' . $uuid . '.';
            $kind = (string)$row->kind;
            $kind = isset(self::KIND_FIELDS[$kind]) ? $kind : 'host';
            $host = trim((string)$row->host);
            if ($kind === 'host' && $host === '') {
                $messages->appendMessage(new Message(gettext('Give the host: an IPv4 or IPv6 address, or a MAC address.'), $at . 'host'));
            } elseif ($kind === 'host' && Host::parse($host) === null) {
                $messages->appendMessage(new Message(gettext('An IPv4 or IPv6 address, or a MAC address.'), $at . 'host'));
            } elseif ($kind === 'user' && trim((string)$row->identity_user) === '') {
                $messages->appendMessage(new Message(gettext('Choose a user of User Identity.'), $at . 'identity_user'));
            } elseif ($kind === 'group' && trim((string)$row->identity_group) === '') {
                $messages->appendMessage(new Message(gettext('Choose a group of User Identity.'), $at . 'identity_group'));
            }
            $volume = trim((string)$row->volume);
            $minutes = trim((string)$row->minutes);
            if ($volume === '' && $minutes === '') {
                $messages->appendMessage(new Message(gettext('Give a volume, minutes of use, or both.'), $at . 'volume'));
            }
            $longest = self::CYCLE_MINUTES[(string)$row->cycle] ?? null;
            if ($minutes !== '' && ctype_digit($minutes) && $longest !== null && (int)$minutes > $longest) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('A cycle of this length holds %d minutes at most.'), $longest),
                    $at . 'minutes'
                ));
            }
        }
        return $messages;
    }
}
