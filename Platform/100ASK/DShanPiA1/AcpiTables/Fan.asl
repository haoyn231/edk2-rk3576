/** @file
 *
 *  Secondary System Description Table (SSDT): 100ASK DShanPi A1 PWM fan
 *  on PWM1 channel 0 (0x2ADD0000, GPIO0_PB4 fn12, 20 kHz, inverted).
 *
 *  Copyright (c) 2026, Jiaxing Hu <gahing@gahingwoo.com>
 *  Copyright (c) 2026, 100ASK DShanPi A1 EDK2 Port
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

DefinitionBlock ("Fan.aml", "SSDT", 2, "RKCP  ", "RKFAN   ", 1)
{
  External (\_SB.TZ01, ThermalZoneObj)

  Scope (\_SB) {
    // pwm1_6ch_0 @ 0x2ADD0000 (rk3576.dtsi)
    OperationRegion (FPWM, SystemMemory, 0x2ADD0000, 0x18)
    Field (FPWM, DWordAcc, NoLock, WriteAsZeros) {
      Offset (0x04),
      FENA, 32,     // ENABLE: [2] CTRL_UPDATE_EN, [1] PWM_EN, [0] PWM_CLK_EN
      Offset (0x10),
      FPER, 32,     // PERIOD
      FDTY, 32,     // DUTY
    }

    Mutex (FNMX, 0)
    Name (FNST, 7)
    Name (FTON, 3332)

    Name (FDL0, 50)
    Name (FDL1, 75)
    Name (FDL2, 100)
    Name (FDLO, 0)

    Method (FNUP, 0, Serialized) {
      If ((FENA & 3) != 3) {
        Return ()
      }

      Local1 = FPER
      If (Local1 == 0) {
        Return ()
      }

      If (FNST & 4) {
        Local0 = FDL2
      } ElseIf (FNST & 2) {
        Local0 = FDL1
      } ElseIf (FNST & 1) {
        Local0 = FDL0
      } Else {
        Local0 = FDLO
      }

      FDTY = (Local1 * Local0) / 100
      FENA = 0x00040004
    }

    Method (FNSE, 2, Serialized) {
      Acquire (FNMX, 0xFFFF)
      Local0 = FNST
      If (Arg1) {
        FNST |= Arg0
      } Else {
        FNST &= (0x7 ^ Arg0)
      }
      Local1 = (FNST != Local0)
      FNUP ()
      Release (FNMX)

      If (Local1) {
        Notify (\_SB.TZ01, 0x81)
      }
    }

    Method (FTRP, 3, NotSerialized) {
      If (FNST & Arg0) {
        Return (Arg2)
      }
      Return (Arg1)
    }

    PowerResource (FPR0, 0, 0) {
      Method (_STA) { Return ((FNST >> 0) & 1) }
      Method (_ON)  { FNSE (1, 1) }
      Method (_OFF) { FNSE (1, 0) }
    }

    PowerResource (FPR1, 0, 0) {
      Method (_STA) { Return ((FNST >> 1) & 1) }
      Method (_ON)  { FNSE (2, 1) }
      Method (_OFF) { FNSE (2, 0) }
    }

    PowerResource (FPR2, 0, 0) {
      Method (_STA) { Return ((FNST >> 2) & 1) }
      Method (_ON)  { FNSE (4, 1) }
      Method (_OFF) { FNSE (4, 0) }
    }

    Device (FAN0) {
      Name (_HID, EISAID ("PNP0C0B"))
      Name (_UID, 0)
      Name (_PR0, Package () { FPR0 })
    }

    Device (FAN1) {
      Name (_HID, EISAID ("PNP0C0B"))
      Name (_UID, 1)
      Name (_PR0, Package () { FPR1 })
    }

    Device (FAN2) {
      Name (_HID, EISAID ("PNP0C0B"))
      Name (_UID, 2)
      Name (_PR0, Package () { FPR2 })
    }
  }

  Scope (\_SB.TZ01) {
    Method (_AC0, 0, NotSerialized) {
      Return (\_SB.FTRP (4, \_SB.FTON + 200, \_SB.FTON + 150))
    }
    Name (_AL0, Package () { \_SB.FAN2 })
    Method (_AC1, 0, NotSerialized) {
      Return (\_SB.FTRP (2, \_SB.FTON + 100, \_SB.FTON + 50))
    }
    Name (_AL1, Package () { \_SB.FAN1 })
    Method (_AC2, 0, NotSerialized) {
      Return (\_SB.FTRP (1, \_SB.FTON, \_SB.FTON - 100))
    }
    Name (_AL2, Package () { \_SB.FAN0 })
  }
}
