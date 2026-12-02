/** @file
 *
 *  Differentiated System Description Table (DSDT)
 *  100ASK DShanPi A1 (RK3576)
 *
 *  Board-level highlights:
 *    - Dual Gigabit Ethernet: GMAC0 + GMAC1
 *    - Onboard eMMC (sdhci @ 0x2A330000) + microSD (sdmmc @ 0x2A310000)
 *    - PCIe0 M.2 slot via combphy0_ps (reset GPIO1_PB7)
 *    - RK806 PMIC on I2C1 @ 0x23, HYM8563 RTC on I2C2 @ 0x51
 *    - HDMI TX (VP0) + HDMI audio (SAI6)
 *    - PWM fan on PWM1 ch0 (0x2ADD0000) in Fan.asl SSDT
 *
 *  Copyright (c) 2020, Pete Batard <pete@akeo.ie>
 *  Copyright (c) 2018-2020, Andrey Warkentin <andrey.warkentin@gmail.com>
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Copyright (c) 2021, ARM Limited. All rights reserved.
 *  Copyright (c) 2026, 100ASK DShanPi A1 EDK2 Port
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 *
 **/

#include "AcpiTables.h"

DefinitionBlock ("Dsdt.aml", "DSDT", 2, "RKCP  ", "RK3576  ", 2)
{
  Scope (\_SB_)
  {
    include ("DsdtCommon.asl")
    include ("Cpu.asl")
    include ("Pcie.asl")
    include ("Emmc.asl")
    include ("Sdhc.asl")
    include ("Gpio.asl")
    include ("Dma.asl")
    include ("I2c.asl")

    // RK806 PMIC on I2C1 @ 0x23
    Scope (I2C1) {
      Device (PMC0) {
        Name (_HID, "RKCP0806")
        Name (_CID, "PRP0001")
        Name (_UID, 0)
        Name (_CRS, ResourceTemplate () {
          I2cSerialBusV2 (0x0023, ControllerInitiated, 100000,
                          AddressingMode7Bit, "\\_SB.I2C1",
                          0x00, ResourceConsumer, , Exclusive,)
        })
        Name (_DSD, Package () {
          ToUUID("daffd814-6eba-4d8c-8a91-bc9bbf4aa301"),
          Package () {
            Package () { "compatible", Package () { "rockchip,rk806" } },
          }
        })
        Method (_STA) { Return (0xf) }
      }
    }

    // HYM8563 RTC on I2C2 @ 0x51
    Scope (I2C2) {
      Device (RTC0) {
        Name (_HID, "HYMB0001")
        Name (_UID, 0)
        Name (_CRS, ResourceTemplate () {
          I2cSerialBusV2 (0x0051, ControllerInitiated, 100000,
                          AddressingMode7Bit, "\\_SB.I2C2",
                          0x00, ResourceConsumer, , Exclusive,)
        })
        Method (_STA) { Return (0xf) }
      }
    }

    include ("Spi.asl")
    include ("Usb3Host0.asl")
    include ("Usb3Host1.asl")
    include ("Usb3Host2.asl")
    include ("Sata.asl")

    // Dual Gigabit Ethernet (GMAC0 + GMAC1)
    include ("Gmac0.asl")
    include ("Gmac1.asl")

    include ("Display.asl")
    include ("Gpu.asl")

#if FixedPcdGetBool (PcdHdmiAudioPreset)
    include ("Sai.asl")
#endif

    include ("Thermal.asl")

    // SARADC channel 1 adc-keys (1.8 V vref; vol-up at 17 mV in SDK DTS)
#define BOARD_SARADC_KEYS_CHANNEL     1
#define BOARD_SARADC_KEYS_KEYUP_UV    1800000
#define BOARD_SARADC_KEYS_PRESS_UV    17000
#define BOARD_SARADC_KEYS_CODE        0x73
    include ("Saradc.asl")
  }
}
