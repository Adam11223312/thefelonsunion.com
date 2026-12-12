<?php
// Checked 2026-12-11 against Community Shelter Board and Ohio official sources.
// Warming centers: https://www.csb.org/get-help/winter-warming-centers/
// Hours and space change. A warming center is not a guaranteed bed.
return [
  'warming_source' => 'https://www.csb.org/get-help/winter-warming-centers/',
  'warming' => [
    ['name'=>'Homeless Hotline','phone'=>'614.274.7000','detail'=>'24 hours a day, 7 days a week. Call for shelter options and referrals.'],
    ['name'=>'3rd Shift Warming/Cooling Center (First English Lutheran Church)','phone'=>'614.506.9873 / 614.252.3191','detail'=>'1015 E. Main St. 43205. Open 24/7, walk-in. Pet-friendly, based on availability.'],
    ['name'=>'Southside / Community Development for All People','phone'=>'614.584.3902','detail'=>'1596 Parsons Avenue 43207. Open 24/7, walk-in.'],
    ['name'=>'Star House','phone'=>'614.826.5868','detail'=>'1220 Corrugated Way 43201. Ages 14-24. Drop-in 365 days a year, 10:30 pm-2 pm.'],
    ['name'=>'West / Step in the Right Direction (Westgate United Methodist)','phone'=>'614.381.0623','detail'=>'61 S. Powell Ave. 43204. 9 pm - 7 am. Opening date listed 12/15/26. Walk-in.'],
    ['name'=>'Jordan\'s Crossing','phone'=>'614.564.9616','detail'=>'342 N. Hague Ave. 43204. Monday-Friday 9 am-4 pm, Friday dinner 5:30 pm, Saturday 9 am-12 pm, Sunday closed.'],
    ['name'=>'The Open Shelter','phone'=>'614.222.2885','detail'=>'1037 Parsons Ave. 43206. Monday-Friday 10 am-2 pm.'],
    ['name'=>'Columbus Relief','phone'=>'614.517.2038','detail'=>'2000 Parsons Ave. 43206. Tues., Wed., Thurs. and Sat. 10 am-2 pm. Laundry and showers may be scheduled weekdays 11am-2pm by calling.'],
    ['name'=>'Libraries and recreation centers','phone'=>'614.645.2275 (library)','detail'=>'Not official warming centers, but open to the public during normal business hours. In extreme weather call first to confirm hours. Full list on the Community Shelter Board page.'],
    ['name'=>'Mount Carmel Housing Outreach','phone'=>'614.234.4646','detail'=>'Leave a message about someone living outside. Not a crisis hotline. Immediate health or safety danger: 911.'],
  ],
  'snap' => [
    'official_url' => 'https://ssp.benefits.ohio.gov/apspssp/ssp.portal',
    'phone' => '1-844-640-6446',
    'title' => 'SNAP food assistance - apply on the official Ohio site',
    'steps' => [
      'Apply yourself on the official Ohio Benefits Self-Service Portal (link below), by phone at 1-844-640-6446, on paper form JFS 07200, or at Franklin County Job and Family Services.',
      'Never give your Social Security number, password or PIN to the Felons Union or type it on this website. Enter it only on the official Ohio site, or give it to county JFS.',
      'Have ready if you can: photo ID, Social Security number (official site only), where you live or get mail, who is in your household, income, rent and utility costs. You can start even if you do not have everything.',
      'Finish and sign the application yourself, save the confirmation, then do the interview county JFS asks for and send any documents they request.',
      'County JFS decides eligibility. The union cannot promise SNAP and does not submit the application for you. An officer can sit with you and help you through the official application if you ask.',
    ],
  ],
  'insurance' => [
    'title' => 'Health insurance / Medicaid - official channels only',
    'warning' => 'Never give your Social Security number, password, PIN or member ID to the Felons Union or type it on this website. Enter it only on the official government site, or give it to county JFS. The union does not submit insurance applications for you and cannot promise coverage; an officer can sit with you and help you through the official application if you ask.',
    'channels' => [
      ['name'=>'Ohio Medicaid (and children\'s coverage)','phone'=>'1-844-640-6446 (TTY 711)','link'=>'https://ssp.benefits.ohio.gov/apspssp/ssp.portal','detail'=>'Apply yourself on the official Ohio Benefits Self-Service Portal, or call or visit Franklin County Job and Family Services. Ohio Medicaid Consumer Hotline: 800-324-8680. Have ID, household, income and address ready if you can; you can start without everything.'],
      ['name'=>'Health Insurance Marketplace','phone'=>'See the official help page for the Marketplace Call Center','link'=>'https://www.healthcare.gov/','detail'=>'Official U.S. government site. Apply and enroll yourself, compare plans and cost savings. Free application help: https://www.healthcare.gov/apply-and-enroll/get-help-applying/ . Enrollment windows apply.'],
      ['name'=>'Medicare','phone'=>'1-800-MEDICARE (1-800-633-4227), TTY 1-877-486-2048','link'=>'https://www.medicare.gov/talk-to-someone','detail'=>'24 hours a day, 7 days a week except certain federal holidays. Sign-up for Part A and/or Part B is through Social Security; Medicare can direct you.'],
      ['name'=>'Already have coverage or a problem with a plan?','phone'=>'Ohio Medicaid Consumer Hotline 800-324-8680; Medicare 1-800-633-4227','link'=>'https://www.healthcare.gov/apply-and-enroll/get-help-applying/','detail'=>'Use the official number for the coverage you have. Do not pay anyone who calls you out of the blue asking for your member ID or money to keep your coverage.'],
    ],
  ],
];
