<?php
declare(strict_types=1);
/*
 * In-line lists for RB-FU-SIGNUP-1.
 *
 * A person is in a line only for what they actually checked on the sign-up.
 * Every line keeps filing order (the receipt sequence). These lists are
 * derived from the signed sign-up record, so records made before this file
 * existed appear correctly too. Being in line is not a promise of a job,
 * bed, benefit, coverage, voucher or anything else.
 */

function david_line_definitions(): array {
    return [
        ['key' => 'shelter_tonight', 'label' => 'Shelter tonight / warming', 'picked' => 'checked cold / shelter tonight'],
        ['key' => 'jobs', 'label' => 'Jobs', 'picked' => 'checked Job / work'],
        ['key' => 'snap', 'label' => 'SNAP food assistance', 'picked' => 'asked for SNAP help'],
        ['key' => 'insurance', 'label' => 'Insurance / Medicaid', 'picked' => 'asked for insurance / Medicaid help'],
        ['key' => 'housing', 'label' => 'Housing / shelter', 'picked' => 'checked Housing / shelter'],
        ['key' => 'education', 'label' => 'Education / GED / training', 'picked' => 'checked Education / GED / training'],
        ['key' => 'health', 'label' => 'Health / mental health / recovery', 'picked' => 'checked Health / mental health / recovery'],
        ['key' => 'family', 'label' => 'Family / children', 'picked' => 'checked Family / children'],
        ['key' => 'mentorship', 'label' => 'Mentor / peer support', 'picked' => 'checked Mentor / peer support'],
        ['key' => 'legal', 'label' => 'Legal / record sealing', 'picked' => 'checked Legal / record sealing'],
        ['key' => 'community', 'label' => 'Community / safe spaces', 'picked' => 'checked Community / safe spaces'],
        ['key' => 'financial', 'label' => 'Money / budgeting / credit', 'picked' => 'checked Money / budgeting / credit'],
        ['key' => 'second_chances', 'label' => 'ID / reentry / second chances', 'picked' => 'checked ID / reentry / second chances'],
        ['key' => 'advocacy', 'label' => 'Advocacy', 'picked' => 'checked Advocacy'],
        ['key' => 'voter', 'label' => 'Voting', 'picked' => 'checked Voting'],
        ['key' => 'technology', 'label' => 'Computer / internet / digital skills', 'picked' => 'checked Computer / internet / digital skills'],
        ['key' => 'social', 'label' => 'Food / clothing / rides / benefits', 'picked' => 'checked Food / clothing / rides / benefits'],
    ];
}

function david_in_line(array $record, string $key): bool {
    $needs = is_array($record['needs'] ?? null) ? $record['needs'] : [];
    if ($key === 'shelter_tonight') return !empty($record['urgent_cold']);
    if ($key === 'jobs') return in_array('employment', $needs, true);
    if ($key === 'snap') return !empty($record['snap_help']);
    if ($key === 'insurance') return !empty($record['insurance_help']);
    return in_array($key, $needs, true);
}

/* People in one line, filing order preserved. $records must already be in
 * receipt-sequence order, as the verified ledger is. */
function david_line_people(array $records, string $key): array {
    return array_values(array_filter($records, fn($r) => david_in_line($r, $key)));
}

/* Every line this person is in, with their place in that line. */
function david_lines_for(array $record, array $records): array {
    $lines = [];
    foreach (david_line_definitions() as $line) {
        if (!david_in_line($record, $line['key'])) continue;
        $position = 0;
        foreach (david_line_people($records, $line['key']) as $i => $person) {
            if (($person['receipt'] ?? null) === ($record['receipt'] ?? null)) {
                $position = $i + 1;
                break;
            }
        }
        $lines[] = [
            'key' => $line['key'],
            'label' => $line['label'],
            'position' => $position,
        ];
    }
    return $lines;
}
