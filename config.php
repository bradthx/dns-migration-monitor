<?php
/**
 * Project runtime options.
 *
 * Copyright (c) 2026 Brad Boegler <bradthx@gmail.com>. GNU GPLv3.
 */

declare(strict_types=1);

return [
    // SPF RR type is obsolete, TXT is the current standard.
    // Default is true so SPF rows are skipped unless you disable this.
    'ignore_spf_records' => true,

    // Default is false so AXFR probe queries are skipped unless enabled.
    'enable_axfr_check' => false,

    // Default is true so legacy DNS Provider 1 MX targets that incorrectly
    // have the zone appended are treated as equal to corrected DNS Provider 2
    // targets with the appended zone removed.
    'allow_mx_appended_zone_correction' => true,

    // Default is true so legacy DNS Provider 1 SRV targets that incorrectly
    // have the zone appended are treated as equal to the corrected DNS Provider 2
    // target when priority, weight, and port are otherwise identical.
    'allow_srv_appended_zone_correction' => true,

    // Default is true so legacy DNS Provider 1 CNAME targets that incorrectly
    // have the zone appended are treated as equal to corrected DNS Provider 2
    // targets with the appended zone removed.
    'allow_cname_appended_zone_correction' => true,
];
