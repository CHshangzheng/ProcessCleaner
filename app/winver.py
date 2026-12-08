# -*- coding: utf-8 -*-
"""先认系统，再决定这套功能怎么开。

Win10/11（Build 10240+）：全功能，内核驱动可用。
Win8.1：用户态全开，内核驱动不可用。
Win7 / Win8：只走用户态的老 API，界面标「兼容模式」。
"""

import sys

WIN7 = 6, 1
WIN8 = 6, 2
WIN81 = 6, 3


def info():
    try:
        v = sys.getwindowsversion()
        major, minor, build = int(v.major), int(v.minor), int(v.build)
    except Exception:
        major, minor, build = 0, 0, 0

    if major == 10 and build >= 22000:
        name = 'Windows 11'
    elif major == 10:
        name = 'Windows 10'
    elif (major, minor) == WIN81:
        name = 'Windows 8.1'
    elif (major, minor) == WIN8:
        name = 'Windows 8'
    elif (major, minor) == WIN7:
        name = 'Windows 7'
    elif major == 6 and minor == 0:
        name = 'Windows Vista'
    elif major == 5 and minor >= 1:
        name = 'Windows XP'
    else:
        name = 'Windows %d.%d' % (major, minor)

    full = ('%s (Build %d)' % (name, build)) if build else name

    if major == 10 and build >= 10240:
        tier = 'full'          # 全功能
    elif (major, minor) == WIN81:
        tier = 'basic'         # 用户态全开，无内核驱动
    elif (major, minor) in (WIN7, WIN8):
        tier = 'legacy'        # 老系统，只留用户态
    else:
        tier = 'legacy'

    return {
        'major': major, 'minor': minor, 'build': build,
        'name': name, 'full': full, 'tier': tier,
        'kernel_ok': tier == 'full',
        'legacy': tier == 'legacy',
    }


def title_suffix():
    i = info()
    if i['legacy']:
        return '%s · 兼容模式' % i['name']
    return i['name']
