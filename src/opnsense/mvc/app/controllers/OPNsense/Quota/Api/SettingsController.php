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

namespace OPNsense\Quota\Api;

use OPNsense\Base\ApiMutableModelControllerBase;

class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'quota';
    protected static $internalModelClass = '\OPNsense\Quota\Quota';

    /* the quota rows: a host, a user or a group each, by volume, by minutes of use, or both */

    public function searchQuotasAction()
    {
        return $this->searchBase(
            'quotas.quota',
            ['enabled', 'kind', 'host', 'identity_user', 'identity_group', 'volume', 'minutes', 'cycle', 'week_day', 'month_day',
             'description'],
            'host'
        );
    }

    public function getQuotaAction($uuid = null)
    {
        return $this->getBase('quota', 'quotas.quota', $uuid);
    }

    public function addQuotaAction()
    {
        return $this->addBase('quota', 'quotas.quota');
    }

    public function setQuotaAction($uuid)
    {
        return $this->setBase('quota', 'quotas.quota', $uuid);
    }

    public function delQuotaAction($uuid)
    {
        return $this->delBase('quotas.quota', $uuid);
    }

    public function toggleQuotaAction($uuid, $enabled = null)
    {
        return $this->toggleBase('quotas.quota', $uuid, $enabled);
    }
}
