<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). Any copy, port, translation or
 * rewrite of this file, by any person or tool, must keep these lines and the BSD-2-Clause licence
 * text; removing them infringes the author's copyright.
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
