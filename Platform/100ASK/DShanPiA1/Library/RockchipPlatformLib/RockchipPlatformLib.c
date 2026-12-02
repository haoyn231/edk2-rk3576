/** @file
 *
 *  RockchipPlatformLib.c: Board-specific init for 100ASK DShanPi A1 (RK3576)
 *
 *  All GPIO pins and hardware parameters verified from 100ask-rk3576_SDK:
 *    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-100ask-dshanpi-a1-linux.dts
 *    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-100ask-dshanpi-a1-common.dtsi
 *    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-rk806.dtsi
 *    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-pinctrl.dtsi
 *
 *  Board pin summary:
 *    - PMIC:         RK806 @ I2C1 0x23 (i2c1m0: GPIO0 PB2/PB3 fn11)
 *    - RTC:          HYM8563 @ I2C2 0x51 (i2c2m0: GPIO0 PB7/PC0 fn9)
 *    - eMMC:         sdhci @ 0x2A330000 (GPIO1 PA0-PA7, PB0-PB3 fn1)
 *    - microSD:      sdmmc @ 0x2A310000 (GPIO2 PA0-PA5 fn1, GPIO0 PA7 fn1)
 *    - GMAC0:        eth0m0_* (GPIO3 fn3), rgmii-rxid, tx_delay=0x1b, reset GPIO0_PC2 active-low
 *    - GMAC1:        eth1m0_* (GPIO2 fn2), rgmii-rxid, tx_delay=0x1a, reset GPIO0_PC5 active-low
 *    - HDMI TX:      5V enable GPIO2_PB0 active-high
 *    - USB-A HOST:   vcc5v0_host GPIO0_PC7 active-high (DRD1)
 *    - USB-C OTG/DP: vbus5v0_typec GPIO1_PC1 (HUSB311 @ I2C9 0x4e; left off in UEFI)
 *    - PCIe0 (M.2):  reset-gpios GPIO1_PB7 (active-high in DTS; PERST# active-low)
 *    - PWM Fan:      pwm1_6ch_0 @ 0x2ADD0000, pwm1m0_ch0 GPIO0_PB4 fn12, 20 kHz, inverted
 *
 *  Copyright (c) 2021, Rockchip Limited.
 *  Copyright (c) 2023-2025, Mario Bălănică <mariobalanica02@gmail.com>
 *  Copyright (c) 2026, 100ASK DShanPi A1 EDK2 Port
 *
 *  SPDX-License-Identifier: BSD-2-Clause-Patent
 **/

#include <Base.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/GpioLib.h>
#include <Library/RK806.h>
#include <Library/PcdLib.h>
#include <Library/Rk3576PwmLib.h>
#include <Library/RockchipPlatformLib.h>
#include <Library/TimerLib.h>
#include <Soc.h>
#include <VarStoreData.h>

#define PMU1CRU_BASE  0x27220000UL

/*
 * RK806 PMIC voltage init for 100ASK DShanPi A1.
 *
 * Only the two CPU rails are raised here (800 mV clears 1608 MHz on both
 * clusters with 50 mV margin, inside the 550-950 mV range in rk3576-rk806.dtsi).
 * All other rails keep the values configured by the PMIC/SPL.
 *
 *   DCDC1 -> vdd_cpu_big_s0 (A72, 550-950 mV)
 *   DCDC3 -> vdd_cpu_lit_s0 (A53, 550-950 mV)
 */
static struct regulator_init_data rk806_init_data[] = {
  RK8XX_VOLTAGE_INIT (MASTER_BUCK1, 800000),   /* vdd_cpu_big_s0 (A72) */
  RK8XX_VOLTAGE_INIT (MASTER_BUCK3, 800000),   /* vdd_cpu_lit_s0 (A53) */
};

/*
 * SdmmcIoMux: microSD card iomux (sdmmc: mmc@2a310000)
 *
 * From rk3576-100ask-dshanpi-a1-common.dtsi:
 *   pinctrl-0 = <&sdmmc0_clk &sdmmc0_cmd &sdmmc0_det &sdmmc0_bus4>;
 *   vmmc-supply = <&vcc_3v3_s0>;
 * No sdmmc0_pwren muxed.
 */
VOID
EFIAPI
SdmmcIoMux (
  VOID
  )
{
  /* Ungate SDGMAC root clock */
  MmioWrite32 (CRU_CLKGATE_CON (42), (1U << (0 + 16)) | (0U << 0));

  /* Ungate SDMMC0 clocks */
  MmioWrite32 (CRU_CLKGATE_CON (43), (1U << (1 + 16)) | (0U << 1));
  MmioWrite32 (CRU_CLKGATE_CON (43), (1U << (2 + 16)) | (0U << 2));

  /* sdmmc0_bus4: GPIO2 PA0-PA3 function 1 */
  GpioPinSetFunction (2, GPIO_PIN_PA0, 1);
  GpioPinSetFunction (2, GPIO_PIN_PA1, 1);
  GpioPinSetFunction (2, GPIO_PIN_PA2, 1);
  GpioPinSetFunction (2, GPIO_PIN_PA3, 1);
  /* sdmmc0_cmd: GPIO2 PA4 function 1 */
  GpioPinSetFunction (2, GPIO_PIN_PA4, 1);
  /* sdmmc0_clk: GPIO2 PA5 function 1 */
  GpioPinSetFunction (2, GPIO_PIN_PA5, 1);
  /* sdmmc0_det: GPIO0 PA7 function 1 */
  GpioPinSetFunction (0, GPIO_PIN_PA7, 1);

  DEBUG ((DEBUG_INFO, "DShanPi-A1 SdmmcIoMux: SDMMC0 clocks ungated + iomux set\n"));
}

/*
 * SdhciEmmcIoMux: onboard eMMC iomux (sdhci: mmc@2a330000)
 *
 *   emmc_bus8:    GPIO1 PA0-PA7 (fn 1)
 *   emmc_cmd:     GPIO1 PB0     (fn 1)
 *   emmc_clk:     GPIO1 PB1     (fn 1)
 *   emmc_strb:    GPIO1 PB2     (fn 1)
 *   emmc_rstnout: GPIO1 PB3     (fn 1)
 */
VOID
EFIAPI
SdhciEmmcIoMux (
  VOID
  )
{
  /* Ungate NVM root clocks */
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (0 + 16)) | (0U << 0));
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (1 + 16)) | (0U << 1));

  /* Ungate eMMC clocks */
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (8 + 16)) | (0U << 8));
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (9 + 16)) | (0U << 9));
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (10 + 16)) | (0U << 10));
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (11 + 16)) | (0U << 11));
  MmioWrite32 (CRU_CLKGATE_CON (33), (1U << (12 + 16)) | (0U << 12));

  GpioPinSetFunction (1, GPIO_PIN_PA0, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA1, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA2, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA3, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA4, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA5, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA6, 1);
  GpioPinSetFunction (1, GPIO_PIN_PA7, 1);
  GpioPinSetFunction (1, GPIO_PIN_PB0, 1);
  GpioPinSetFunction (1, GPIO_PIN_PB1, 1);
  GpioPinSetFunction (1, GPIO_PIN_PB2, 1);
  GpioPinSetFunction (1, GPIO_PIN_PB3, 1);

  DEBUG ((DEBUG_INFO, "DShanPi-A1 SdhciEmmcIoMux: eMMC clocks ungated + iomux set\n"));
}

/*
 * Rk806SpiIomux: RK806 is on I2C1 (not SPI). No-op.
 */
VOID
EFIAPI
Rk806SpiIomux (
  VOID
  )
{
}

VOID
EFIAPI
Rk806Configure (
  VOID
  )
{
  UINTN  RegCfgIndex;

  RK806Init ();
  RK806PinSetFunction (MASTER, 1, 0);  /* gpio_pwrctrl1 = pin_fun0 (null) */

  for (RegCfgIndex = 0; RegCfgIndex < ARRAY_SIZE (rk806_init_data); RegCfgIndex++) {
    RK806RegulatorInit (rk806_init_data[RegCfgIndex]);
  }
}

VOID
EFIAPI
SetCPULittleVoltage (
  IN UINT32  Microvolts
  )
{
  struct regulator_init_data  Rk806CpuLittleSupply =
    RK8XX_VOLTAGE_INIT (MASTER_BUCK3, Microvolts);

  RK806RegulatorInit (Rk806CpuLittleSupply);
}

/*
 * NorFspiIomux / NorFspiEnableClock: DShanPi A1 has no SPI NOR; kept for
 * NorFlashDxe linkage (PcdNvStoragePreferSpiFlash = FALSE).
 */
VOID
EFIAPI
NorFspiIomux (
  VOID
  )
{
}

VOID
EFIAPI
NorFspiEnableClock (
  UINT32  *CruBase
  )
{
  UINTN  GateCon33 = (UINTN)CruBase + 0x800 + 33 * 4;

  MmioWrite32 (GateCon33, (1U << (0 + 16)) | (0U << 0));
  MmioWrite32 (GateCon33, (1U << (1 + 16)) | (0U << 1));
  MmioWrite32 (GateCon33, (1U << (6 + 16)) | (0U << 6));
  MmioWrite32 (GateCon33, (1U << (7 + 16)) | (0U << 7));
}

/*
 * GmacIomux: Dual Gigabit Ethernet (GMAC0 + GMAC1)
 *
 * From rk3576-100ask-dshanpi-a1-common.dtsi & rk3576-pinctrl.dtsi:
 *
 * gmac0 (eth0m0_*, GPIO3 fn3; external PHY crystal, no ethm0_clk0_25m_out):
 *   eth0m0_miim:      GPIO3_PA5 (MDIO), GPIO3_PA6 (MDC)
 *   eth0m0_rx_bus2:   GPIO3_PA7 (RXCTL), GPIO3_PB2 (RXD0), GPIO3_PB1 (RXD1)
 *   eth0m0_tx_bus2:   GPIO3_PB3 (TXCTL), GPIO3_PB5 (TXD0), GPIO3_PB4 (TXD1)
 *   eth0m0_rgmii_clk: GPIO3_PD1 (RXCLK), GPIO3_PB6 (TXCLK)
 *   eth0m0_rgmii_bus: GPIO3_PD3 (RXD2), GPIO3_PD2 (RXD3), GPIO3_PC3 (TXD2), GPIO3_PC2 (TXD3)
 *
 * gmac1 (eth1m0_*, GPIO2 fn2; external PHY crystal, no ethm0_clk1_25m_out):
 *   eth1m0_miim:      GPIO2_PD4 (MDC), GPIO2_PD5 (MDIO)
 *   eth1m0_rx_bus2:   GPIO2_PD3 (RXCTL), GPIO2_PD1 (RXD0), GPIO2_PD2 (RXD1)
 *   eth1m0_tx_bus2:   GPIO2_PD0 (TXCTL), GPIO2_PC6 (TXD0), GPIO2_PC7 (TXD1)
 *   eth1m0_rgmii_clk: GPIO2_PC2 (RXCLK), GPIO2_PC5 (TXCLK)
 *   eth1m0_rgmii_bus: GPIO2_PC0 (RXD2), GPIO2_PC1 (RXD3), GPIO2_PC3 (TXD2), GPIO2_PC4 (TXD3)
 */
VOID
EFIAPI
GmacIomux (
  IN UINT32  Id
  )
{
  switch (Id) {
    case 0:
      /* eth0m0_miim */
      GpioPinSetFunction (3, GPIO_PIN_PA5, 3);
      GpioPinSetFunction (3, GPIO_PIN_PA6, 3);
      /* eth0m0_rx_bus2 */
      GpioPinSetFunction (3, GPIO_PIN_PA7, 3);
      GpioPinSetFunction (3, GPIO_PIN_PB2, 3);
      GpioPinSetFunction (3, GPIO_PIN_PB1, 3);
      /* eth0m0_tx_bus2 */
      GpioPinSetFunction (3, GPIO_PIN_PB3, 3);
      GpioPinSetFunction (3, GPIO_PIN_PB5, 3);
      GpioPinSetFunction (3, GPIO_PIN_PB4, 3);
      /* eth0m0_rgmii_clk */
      GpioPinSetFunction (3, GPIO_PIN_PD1, 3);
      GpioPinSetFunction (3, GPIO_PIN_PB6, 3);
      /* eth0m0_rgmii_bus */
      GpioPinSetFunction (3, GPIO_PIN_PD3, 3);
      GpioPinSetFunction (3, GPIO_PIN_PD2, 3);
      GpioPinSetFunction (3, GPIO_PIN_PC3, 3);
      GpioPinSetFunction (3, GPIO_PIN_PC2, 3);
      break;

    case 1:
      /* eth1m0_miim */
      GpioPinSetFunction (2, GPIO_PIN_PD4, 2);
      GpioPinSetFunction (2, GPIO_PIN_PD5, 2);
      /* eth1m0_rx_bus2 */
      GpioPinSetFunction (2, GPIO_PIN_PD3, 2);
      GpioPinSetFunction (2, GPIO_PIN_PD1, 2);
      GpioPinSetFunction (2, GPIO_PIN_PD2, 2);
      /* eth1m0_tx_bus2 */
      GpioPinSetFunction (2, GPIO_PIN_PD0, 2);
      GpioPinSetFunction (2, GPIO_PIN_PC6, 2);
      GpioPinSetFunction (2, GPIO_PIN_PC7, 2);
      /* eth1m0_rgmii_clk */
      GpioPinSetFunction (2, GPIO_PIN_PC2, 2);
      GpioPinSetFunction (2, GPIO_PIN_PC5, 2);
      /* eth1m0_rgmii_bus */
      GpioPinSetFunction (2, GPIO_PIN_PC0, 2);
      GpioPinSetFunction (2, GPIO_PIN_PC1, 2);
      GpioPinSetFunction (2, GPIO_PIN_PC3, 2);
      GpioPinSetFunction (2, GPIO_PIN_PC4, 2);
      break;

    default:
      break;
  }
}

/*
 * GmacIoPhyReset: Assert/deassert ETH PHY reset GPIO.
 *
 * From rk3576-100ask-dshanpi-a1-common.dtsi:
 *   gmac0: snps,reset-gpio = <&gpio0 RK_PC2 GPIO_ACTIVE_LOW>;
 *   gmac1: snps,reset-gpio = <&gpio0 RK_PC5 GPIO_ACTIVE_LOW>;
 */
VOID
EFIAPI
GmacIoPhyReset (
  IN UINT32   Id,
  IN BOOLEAN  Enable
  )
{
  switch (Id) {
    case 0:
      GpioPinSetDirection (0, GPIO_PIN_PC2, GPIO_PIN_OUTPUT);
      GpioPinWrite (0, GPIO_PIN_PC2, !Enable);  /* active-low */
      break;
    case 1:
      GpioPinSetDirection (0, GPIO_PIN_PC5, GPIO_PIN_OUTPUT);
      GpioPinWrite (0, GPIO_PIN_PC5, !Enable);  /* active-low */
      break;
    default:
      break;
  }
}

/*
 * I2cIomux:
 *   I2C1 (RK806 PMIC): i2c1m0 = GPIO0 PB2 (SCL), PB3 (SDA) fn 11
 *   I2C2 (HYM8563 RTC): i2c2m0 = GPIO0 PB7 (SCL), PC0 (SDA) fn 9
 */
VOID
EFIAPI
I2cIomux (
  UINT32  id
  )
{
  switch (id) {
    case 1:
      GpioPinSetFunction (0, GPIO_PIN_PB2, 11);
      GpioPinSetFunction (0, GPIO_PIN_PB3, 11);
      DEBUG ((DEBUG_INFO, "DShanPi-A1 I2cIomux: I2C1 (PMIC) GPIO0 PB2/PB3 fn11\n"));
      break;
    case 2:
      MmioWrite32 (CRU_CLKGATE_CON (12), (BIT1 | BIT13) << 16);
      GpioPinSetFunction (0, GPIO_PIN_PB7, 9);
      GpioPinSetFunction (0, GPIO_PIN_PC0, 9);
      DEBUG ((DEBUG_INFO, "DShanPi-A1 I2cIomux: I2C2 (RTC) GPIO0 PB7/PC0 fn9\n"));
      break;
    default:
      break;
  }
}

/*
 * UsbPortPowerEnable: USB-A host port 5V enable (DRD1)
 *
 * From rk3576-100ask-dshanpi-a1-common.dtsi:
 *   vcc5v0_host: gpio = <&gpio0 RK_PC7 GPIO_ACTIVE_HIGH>;
 */
VOID
EFIAPI
UsbPortPowerEnable (
  VOID
  )
{
  DEBUG ((DEBUG_INFO, "DShanPi-A1 UsbPortPowerEnable: GPIO0 PC7 -> HIGH (vcc5v0_host)\n"));
  GpioPinWrite (0, GPIO_PIN_PC7, TRUE);
  GpioPinSetDirection (0, GPIO_PIN_PC7, GPIO_PIN_OUTPUT);
}

/*
 * DShanPi A1 uses a HUSB311 (TCPCI) Type-C controller on I2C9 @ 0x4e rather
 * than an FUSB302.  Until a TCPCI driver is added to UEFI, report Unknown
 * orientation and leave USB-C DP Alt Mode to the OS.
 */
USB_TYPEC_ORIENTATION
EFIAPI
UsbTypeCGetOrientation (
  IN UINT32  Port
  )
{
  return UsbTypeCOrientationUnknown;
}

EFI_STATUS
EFIAPI
UsbTypeCDpAltModeEnter (
  IN  UINT32              Port,
  OUT USB_TYPEC_DP_STATE  *State
  )
{
  State->Active        = FALSE;
  State->Hpd           = FALSE;
  State->PinAssignment = '-';
  State->Orientation   = UsbTypeCOrientationUnknown;
  return EFI_UNSUPPORTED;
}

/*
 * Usb2PhyResume: USB2 PHY wakeup + USB clock enable.
 *
 * USB-C VBUS (GPIO1_PC1) is intentionally left untouched here because UEFI
 * does not negotiate CC role with the HUSB311 controller.
 */
VOID
EFIAPI
Usb2PhyResume (
  VOID
  )
{
  /* Step 1: Ungate ALL USB clocks in CLKGATE_CON(47) */
  MmioWrite32 (CRU_CLKGATE_CON (47), 0xFFFF0000);

  /* Step 2: Deassert SIDDQ */
  MmioWrite32 (USB2PHY0_BASE + 0x0010, 0x20000000);
  MmioWrite32 (USB2PHY1_BASE + 0x0010, 0x20000000);

  /* Step 3: First PHY CRU hard reset */
  MmioWrite32 (CRU_SOFTRST_CON (28), 0x00030003);
  MicroSecondDelay (10);
  MmioWrite32 (CRU_SOFTRST_CON (28), 0x00030000);
  MicroSecondDelay (150);

  /* Step 4: HS signal quality tuning */
  MmioWrite32 (USB2PHY0_BASE + 0x000C, 0x0F000900);
  MmioWrite32 (USB2PHY1_BASE + 0x000C, 0x0F000900);
  MmioWrite32 (USB2PHY0_BASE + 0x0010, 0x00180010);
  MmioWrite32 (USB2PHY1_BASE + 0x0010, 0x00180010);

  /* Step 5: Clear phy_sus */
  MmioWrite32 (USB2PHY0_BASE + 0x0000, 0x01FF0000);
  MmioWrite32 (USB2PHY1_BASE + 0x0000, 0x01FF0000);

  /* Step 5b: Second PHY CRU hard reset */
  MmioWrite32 (CRU_SOFTRST_CON (28), 0x00030003);
  MicroSecondDelay (10);
  MmioWrite32 (CRU_SOFTRST_CON (28), 0x00030000);
  MicroSecondDelay (150);

  /* Step 5c: Wait for UTMI clock stabilization */
  MicroSecondDelay (2000);

  DEBUG ((DEBUG_INFO, "DShanPi-A1 Usb2PhyResume: USB2 PHYs resumed (Type-C VBUS untouched)\n"));
}

/*
 * PcieIoInit / PciePowerEn / PciePeReset:
 *
 * From rk3576-100ask-dshanpi-a1-linux.dts:
 *   &pcie0 { reset-gpios = <&gpio1 RK_PB7 GPIO_ACTIVE_HIGH>; status = "okay"; };
 * No separate PCIe power-enable GPIO in the SDK DTS.
 */
VOID
EFIAPI
PcieIoInit (
  UINT32  Segment
  )
{
  if (Segment == 0) {
    GpioPinSetDirection (1, GPIO_PIN_PB7, GPIO_PIN_OUTPUT);
  }
}

VOID
EFIAPI
PciePowerEn (
  UINT32   Segment,
  BOOLEAN  Enable
  )
{
  /* No GPIO-gated PCIe power supply in SDK DTS. */
}

VOID
EFIAPI
PciePeReset (
  UINT32   Segment,
  BOOLEAN  Enable
  )
{
  if (Segment == 0) {
    /* PERST# is active-low: Enable=TRUE asserts reset (LOW), FALSE releases (HIGH). */
    GpioPinWrite (1, GPIO_PIN_PB7, !Enable);
  }
}

/*
 * HdmiTxIomux: HDMI TX 5V enable & VOP2/HDMI clock ungating.
 *
 * From rk3576-100ask-dshanpi-a1-common.dtsi:
 *   &hdmi { enable-gpios = <&gpio2 RK_PB0 GPIO_ACTIVE_HIGH>; };
 */
VOID
EFIAPI
HdmiTxIomux (
  IN UINT32  Id
  )
{
  if (Id != 0) {
    return;
  }

  DEBUG ((DEBUG_INFO, "DShanPi-A1 HdmiTxIomux: GPIO2_PB0 -> HIGH (HDMI 5V enable)\n"));
  GpioPinWrite (2, GPIO_PIN_PB0, TRUE);
  GpioPinSetDirection (2, GPIO_PIN_PB0, GPIO_PIN_OUTPUT);
  MicroSecondDelay (50 * 1000);

  /* CLKGATE_CON(61): VOP Root + VP clocks */
  MmioWrite32 (CRU_CLKGATE_CON (61), 0x3F0D0000 | 0x0000);
  /* CLKGATE_CON(62): DCLK_VP1, DCLK_VP2 */
  MmioWrite32 (CRU_CLKGATE_CON (62), 0x00030000 | 0x0000);
  /* CLKGATE_CON(63): VO0 root + HDCP0 clocks */
  MmioWrite32 (CRU_CLKGATE_CON (63), 0x700B0000 | 0x0000);
  /* CLKGATE_CON(64): HDMI TX clocks */
  MmioWrite32 (CRU_CLKGATE_CON (64), 0x03800000 | 0x0000);

  /* PMU1CRU: PCLK_HDPTX_APB + CLK_HDMITXHDP + PCLK_PMUPHY_ROOT */
  MmioWrite32 (PMU1CRU_BASE + 0x800,      (BIT (1) << 16) | 0U);
  MmioWrite32 (PMU1CRU_BASE + 0x800 + 4,  (BIT (13) << 16) | 0U);
  MmioWrite32 (PMU1CRU_BASE + 0x800 + 20, (BIT (0) << 16) | 0U);

  /* Enable HDPTX PHY analog bias + BGR */
  MmioWrite32 (0x26032000U, ((BIT (6) | BIT (5)) << 16) | (BIT (6) | BIT (5)));
  MicroSecondDelay (100);

  /* Deassert HDMI TX software resets */
  MmioWrite32 (CRU_SOFTRST_CON (64), (BIT (9) << 16) | 0U);
  MmioWrite32 (CRU_SOFTRST_CON (75), (BIT (1) << 16) | 0U);
  MmioWrite32 (PMU1CRU_BASE + 0xA04, (BIT (13) << 16) | 0U);

  MicroSecondDelay (5 * 1000);
  DEBUG ((DEBUG_INFO, "DShanPi-A1 HdmiTxIomux: VOP, HDMI and HDPTX clocks ready\n"));
}

/*
 * PwmFanIoSetup / PwmFanSetSpeed:
 *
 * From rk3576-100ask-dshanpi-a1-linux.dts:
 *   fan: pwm-fan { pwms = <&pwm1_6ch_0 0 50000 1>; };   // 20 kHz, inverted
 *   &pwm1_6ch_0  { pinctrl-0 = <&pwm1m0_ch0>; };        // GPIO0_PB4 fn 12
 */
#define FAN_PWM_CONTROLLER  1
#define FAN_PWM_CHANNEL     0
#define FAN_PWM_PERIOD_NS   FixedPcdGet32 (PcdPwmFanPeriodNs)
#define FAN_PWM_INVERTED    TRUE

VOID
EFIAPI
PwmFanIoSetup (
  VOID
  )
{
  /* pwm1m0_ch0: GPIO0 PB4 function 12 */
  GpioPinSetFunction (0, GPIO_PIN_PB4, 12);
}

VOID
EFIAPI
PwmFanSetSpeed (
  IN UINT32  Percentage
  )
{
  EFI_STATUS  Status;

  if (Percentage > 100) {
    Percentage = 100;
  }

  Status = Rk3576PwmStart (
             FAN_PWM_CONTROLLER,
             FAN_PWM_CHANNEL,
             FAN_PWM_PERIOD_NS,
             (UINT32)(((UINT64)FAN_PWM_PERIOD_NS * Percentage) / 100),
             FAN_PWM_INVERTED
             );
  DEBUG ((
    EFI_ERROR (Status) ? DEBUG_ERROR : DEBUG_INFO,
    "DShanPi-A1 PwmFanSetSpeed: %u%% on PWM1 ch0 (GPIO0 PB4), inverted: %r\n",
    Percentage,
    Status
    ));
}

VOID
EFIAPI
PlatformInitLeds (
  VOID
  )
{
}

VOID
EFIAPI
PlatformSetStatusLed (
  IN BOOLEAN  Enable
  )
{
}

VOID
EFIAPI
PlatformEarlyInit (
  VOID
  )
{
  /*
   * WiFi/BT GPIOs from rk3576-100ask-dshanpi-a1-common.dtsi:
   *   WIFI,poweren_gpio = GPIO1_PC6 (active-high)
   *   BT,reset_gpio     = GPIO1_PC7 (active-high)
   *   WIFI,host_wake    = GPIO0_PB0 (input)
   */
  GpioPinWrite (1, GPIO_PIN_PC6, TRUE);
  GpioPinSetDirection (1, GPIO_PIN_PC6, GPIO_PIN_OUTPUT);

  GpioPinWrite (1, GPIO_PIN_PC7, TRUE);
  GpioPinSetDirection (1, GPIO_PIN_PC7, GPIO_PIN_OUTPUT);

  GpioPinSetDirection (0, GPIO_PIN_PB0, GPIO_PIN_INPUT);

  DEBUG ((DEBUG_INFO, "DShanPi-A1 PlatformEarlyInit: WiFi/BT power GPIOs configured\n"));
}

/*
 * PlatformGetDtbFileGuid: Return GUID for embedded DTB.
 * Must match FILE_GUID in DeviceTree/Vendor.inf and DeviceTree/Mainline.inf.
 */
CONST EFI_GUID *
EFIAPI
PlatformGetDtbFileGuid (
  IN UINT32  CompatMode
  )
{
  STATIC CONST EFI_GUID  VendorDtbFileGuid = {
    /* DeviceTree/Vendor.inf FILE_GUID: c3d4e5f6-100a-4a1b-8c9d-0e1f2a3b4c5e */
    0xc3d4e5f6, 0x100a, 0x4a1b, { 0x8c, 0x9d, 0x0e, 0x1f, 0x2a, 0x3b, 0x4c, 0x5e }
  };
  STATIC CONST EFI_GUID  MainlineDtbFileGuid = {
    /* DeviceTree/Mainline.inf FILE_GUID: b2c3d4e5-100a-4a1b-8c9d-0e1f2a3b4c5d */
    0xb2c3d4e5, 0x100a, 0x4a1b, { 0x8c, 0x9d, 0x0e, 0x1f, 0x2a, 0x3b, 0x4c, 0x5d }
  };

  switch (CompatMode) {
    case FDT_COMPAT_MODE_VENDOR:
      return &VendorDtbFileGuid;
    case FDT_COMPAT_MODE_MAINLINE:
      return &MainlineDtbFileGuid;
  }

  return NULL;
}

EFI_STATUS
EFIAPI
PlatformSdioWifiInit (
  VOID
  )
{
  return EFI_UNSUPPORTED;
}

CONST PIN40_CONFIG *
EFIAPI
PlatformGetPin40Config (
  VOID
  )
{
  return NULL;
}
