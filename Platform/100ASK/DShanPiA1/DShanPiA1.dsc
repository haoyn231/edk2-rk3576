## @file
#
#  UEFI Platform Description for 100ASK DShanPi A1 (RK3576)
#
#  Board:  100ASK DShanPi A1
#  SoC:    RK3576 (4x Cortex-A72 + 4x Cortex-A53)
#  PMIC:   RK806 @ I2C1 0x23 (interrupt GPIO0 PA6)
#  RTC:    HYM8563 @ I2C2 0x51 (interrupt GPIO0 PA0)
#  Debug:  UART0 @ 0x2AD40000, 1500000 8N1
#
#  Hardware configuration verified from 100ask-rk3576_SDK:
#    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-100ask-dshanpi-a1-linux.dts
#    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-100ask-dshanpi-a1-common.dtsi
#    - kernel-6.1/arch/arm64/boot/dts/rockchip/rk3576-rk806.dtsi
#
#  Key board-level hardware:
#    - Storage:   eMMC (sdhci @ 0x2A330000), microSD (sdmmc @ 0x2A310000), UFS
#    - Ethernet:  Dual GbE — GMAC0 (rgmii-rxid, tx_delay=0x1b, reset GPIO0_PC2)
#                            GMAC1 (rgmii-rxid, tx_delay=0x1a, reset GPIO0_PC5)
#    - HDMI TX:   DW HDMI QP (HDMI 2.1), 5V enable GPIO2_PB0 (active-high)
#    - USB-A:     DRD1 host, VBUS enable GPIO0_PC7 (active-high)
#    - USB-C:     DRD0 OTG/DP, VBUS GPIO1_PC1, HUSB311 @ I2C9 0x4e
#    - PCIe0:     M.2 slot (combphy0_ps), PERST# GPIO1_PB7
#    - Fan:       PWM1 ch0 (0x2ADD0000, GPIO0_PB4 fn12), 20 kHz, inverted
#    - Audio:     HDMI audio (SAI6); ES8388 @ I2C4 0x11 / SAI2 (in Linux DTB)
#
#  Copyright (c) 2023-2025, Mario Bălănică <mariobalanica02@gmail.com>
#  Copyright (c) 2026, 100ASK DShanPi A1 EDK2 Port
#
#  SPDX-License-Identifier: BSD-2-Clause-Patent
#
##

################################################################################
[Defines]
  PLATFORM_NAME                  = DShanPiA1
  PLATFORM_VENDOR                = 100ASK
  PLATFORM_GUID                  = a1d53576-100a-4a1b-9c2d-3e4f5a6b7c8d
  PLATFORM_VERSION               = 0.1
  DSC_SPECIFICATION              = 0x00010019
  OUTPUT_DIRECTORY               = Build/$(PLATFORM_NAME)
  VENDOR_DIRECTORY               = Platform/$(PLATFORM_VENDOR)
  PLATFORM_DIRECTORY             = $(VENDOR_DIRECTORY)/$(PLATFORM_NAME)
  SUPPORTED_ARCHITECTURES        = AARCH64
  BUILD_TARGETS                  = DEBUG|RELEASE
  SKUID_IDENTIFIER               = DEFAULT
  FLASH_DEFINITION               = Silicon/Rockchip/RK3576/RK3576.fdf
  RK_PLATFORM_FVMAIN_MODULES     = $(PLATFORM_DIRECTORY)/DShanPiA1.Modules.fdf.inc
  FIRMWARE_VER                   = "0.1"

  # Storage devices (no SPI NOR; NV store lives on eMMC/SD like CM5-IO / TSPI-3M)
  DEFINE RK_SD_ENABLE            = TRUE
  DEFINE RK_EMMC_ENABLE          = TRUE
  DEFINE RK_NOR_FLASH_ENABLE     = TRUE
  DEFINE RK_FVB_ENABLE           = TRUE
  DEFINE RK_RTC8563_ENABLE       = TRUE
  DEFINE RK_I2C_ENABLE           = TRUE
  DEFINE RK_860X_REGULATOR_ENABLE = FALSE

  # Status LEDs
  DEFINE RK_STATUS_LED_ENABLE    = FALSE

  # Dual Gigabit Ethernet (GMAC0 + GMAC1)
  DEFINE RK3576_GMAC_ENABLE      = TRUE

  # PCIe0 (M.2 slot on combphy0_ps, reset GPIO1_PB7)
  DEFINE RK3576_PCIE_ENABLE      = TRUE

  # No SATA on RK3576
  DEFINE RK_AHCI_ENABLE          = FALSE

  # Display: HDMI 2.1 (DW HDMI QP)
  DEFINE RK_DW_HDMI_QP_ENABLE    = TRUE
  DEFINE RK_DISPLAY_ENABLE       = TRUE
  DEFINE RK_AMD_GOP_ENABLE       = FALSE

  # Secure Boot
  DEFINE SECURE_BOOT_ENABLE      = TRUE

  # Networking (PXE + HTTP/HTTPS boot)
  DEFINE NETWORK_ENABLE          = TRUE
  DEFINE NETWORK_SNP_ENABLE      = TRUE
  DEFINE NETWORK_IP4_ENABLE      = TRUE
  DEFINE NETWORK_IP6_ENABLE      = TRUE
  DEFINE NETWORK_PXE_BOOT_ENABLE = TRUE
  DEFINE NETWORK_HTTP_BOOT_ENABLE = TRUE
  DEFINE NETWORK_TLS_ENABLE      = TRUE
  DEFINE RK_REALTEK_UNDI_ENABLE  = FALSE
  DEFINE RK_X86_EMULATOR_ENABLE  = FALSE

  # SMBIOS
  DEFINE RK_PLATFORM_SMBIOS_ENABLE = TRUE

  # USB (DRD0 USB-C + DRD1 USB-A)
  DEFINE RK_USB_ENABLE           = TRUE

  # Boot option "Armbian (U-Boot)" via scripts/build-spl.sh
  DEFINE RK_ARMBIAN_ONCE_ENABLE  = TRUE

  # PocketJS UEFI Control Center & native MCP Streamable HTTP Server
  DEFINE RK_POCKET_UI_ENABLE     = TRUE
  DEFINE RK_MCP_SERVER_ENABLE    = TRUE

!include Silicon/Rockchip/RK3576/RK3576Base.dsc.inc

################################################################################
[LibraryClasses.common]
  RockchipPlatformLib|$(PLATFORM_DIRECTORY)/Library/RockchipPlatformLib/RockchipPlatformLib.inf

################################################################################
[PcdsFixedAtBuild.common]
  # Type-C uses HUSB311 (not FUSB302), so UEFI leaves USB-C VBUS off and does
  # not wait for a device on DRD0 during boot.
  gRK3576TokenSpaceGuid.PcdUsbCDeviceWaitMs|0
  gRK3576TokenSpaceGuid.PcdUsbcDpSupported|FALSE

  # SMBIOS identification
  gRockchipTokenSpaceGuid.PcdPlatformName|"DShanPi A1"
  gRockchipTokenSpaceGuid.PcdPlatformVendorName|"100ASK"
  gRockchipTokenSpaceGuid.PcdFamilyName|"DShanPi"
  gRockchipTokenSpaceGuid.PcdProductUrl|"https://www.100ask.net/"
  gRockchipTokenSpaceGuid.PcdDeviceTreeName|"rk3576-100ask-dshanpi-a1"

  # eMMC speed (52 MHz HighSpeed, matching CM5-IO and TaishanPi 3M)
  gRockchipTokenSpaceGuid.PcdDwcSdhciForceDefaultSpeed|FALSE
  gRockchipTokenSpaceGuid.PcdDwcSdhciForceHighSpeed|TRUE
  gRockchipTokenSpaceGuid.PcdDwcSdhciNonDllStrbinDelay|0xa
  gRockchipTokenSpaceGuid.PcdDwcSdhciDisableSdma|FALSE

  # NV variable store on the boot medium (SD/eMMC 32 MB image layout)
  gRockchipTokenSpaceGuid.PcdRkFvbNvStorageSpiOffset|0x1600000
  gRockchipTokenSpaceGuid.PcdNvStoragePreferSpiFlash|FALSE
  gRockchipTokenSpaceGuid.PcdFitImageFlashAddress|0x800000

  # Dual GMAC: both ports are rgmii-rxid in 100ask-rk3576_SDK DTS:
  #   gmac0: tx_delay = <0x1b>, rx_delay disabled (PHY adds RX delay)
  #   gmac1: tx_delay = <0x1a>, rx_delay disabled (PHY adds RX delay)
  gRK3576TokenSpaceGuid.PcdGmac0TxDelay|0x1b
  gRK3576TokenSpaceGuid.PcdGmac0RxDelay|0
  gRK3576TokenSpaceGuid.PcdGmac1Supported|TRUE
  gRK3576TokenSpaceGuid.PcdGmac1TxDelay|0x1a
  gRK3576TokenSpaceGuid.PcdGmac1RxDelay|0

  # Install both ACPI and FDT (switchable in UEFI setup)
  gRK3576TokenSpaceGuid.PcdConfigTableModeDefault|$(CONFIG_TABLE_MODE_ACPI_FDT)

  # Hide \_SB.PCI0 from ACPI if nothing is installed in the M.2 slot
  gRK3576TokenSpaceGuid.PcdAcpiPcieRequireRootBridge|TRUE

  # TSADC thermal monitoring and 120 C hardware shutdown
  gRK3576TokenSpaceGuid.PcdTsadcEnable|TRUE

  # SARADC converter clock (1 MHz from xin24m) for adc-keys (channel 1)
  gRK3576TokenSpaceGuid.PcdRk3576SaradcClockInit|TRUE

  # RK806 power button (pwrkey enabled in rk3576-rk806.dtsi)
  gRK3576TokenSpaceGuid.PcdAcpiPwrKeySupported|TRUE

  # PWM fan on PWM1 ch0 (0x2ADD0000, GPIO0_PB4 fn12): 20 kHz, inverted
  gRK3576TokenSpaceGuid.PcdPwmFanSpeedDefault|100
  gRK3576TokenSpaceGuid.PcdPwmFanPeriodNs|50000
  gRK3576TokenSpaceGuid.PcdAcpiFanControlSupported|TRUE
  gRK3576TokenSpaceGuid.PcdAcpiFanControlDefault|0

  # Default display mode: 0x80000000 = NATIVE (follow monitor EDID)
  gRK3588TokenSpaceGuid.PcdDisplayModePresetDefault|{ 0x00, 0x00, 0x00, 0x80 }

  # HDMI audio (SAI6)
  gRK3588TokenSpaceGuid.PcdHdmiAudioPreset|TRUE
  # ES8388 is wired to I2C4 + SAI2 on DShanPi A1 (described in Linux DTB)
  gRK3576TokenSpaceGuid.PcdAnalogAudioPreset|FALSE

  # I2C devices managed by UEFI I2cDxe:
  #   I2C1 0x23  RK806 PMIC (runtime-mapped for Rk806I2cPowerOffDxe)
  #   I2C2 0x51  HYM8563 RTC (runtime-mapped for Hym8563RealTimeClockLib)
  gRockchipTokenSpaceGuid.PcdI2cSlaveAddresses|{ 0x23, 0x51 }
  gRockchipTokenSpaceGuid.PcdI2cSlaveBuses|{ 0x1, 0x2 }
  gRockchipTokenSpaceGuid.PcdI2cSlaveBusesRuntimeSupport|{ TRUE, TRUE }

  # RK806 PMIC on I2C1 @ 0x23 (power-off, NPU rail, CPU max freq, GPU rail)
  gRK3576TokenSpaceGuid.PcdRk806I2cBase|0x2AC40000
  gRK3576TokenSpaceGuid.PcdRk806I2cAddress|0x23
  gRK3576TokenSpaceGuid.PcdRk806I2cBus|1

  # CPU maximum frequency setup option (BUCK1 / BUCK3 on RK806)
  gRK3576TokenSpaceGuid.PcdCpuMaxFreqSupported|TRUE
  gRK3576TokenSpaceGuid.PcdCpuMaxFreqDefault|0

  # GPU rail reporting and 775 mV option (BUCK5 = vdd_gpu_s0 on RK806)
  gRK3576TokenSpaceGuid.PcdGpuRailReport|TRUE
  gRK3576TokenSpaceGuid.PcdGpuRail775Supported|TRUE
  gRK3576TokenSpaceGuid.PcdGpuRail775Default|1

  # Enable IPv4 network stack by default so MCP Server is reachable over LAN
  gRockchipTokenSpaceGuid.PcdNetworkStackEnabledDefault|TRUE
  gRockchipTokenSpaceGuid.PcdNetworkStackIpv4EnabledDefault|TRUE
  gRockchipTokenSpaceGuid.PcdMcpServerEnable|TRUE
  gRockchipTokenSpaceGuid.PcdMcpServerPort|8765
  # Enter UEFI Setup UI by default on boot unless BootNext is set
  gRockchipTokenSpaceGuid.PcdBootToSetupByDefault|TRUE

################################################################################
[Components.common]
  $(PLATFORM_DIRECTORY)/AcpiTables/AcpiTables.inf
  $(PLATFORM_DIRECTORY)/DeviceTree/Mainline.inf
  $(PLATFORM_DIRECTORY)/DeviceTree/Vendor.inf
  $(VENDOR_DIRECTORY)/Drivers/LogoDxe/LogoDxe.inf
  Silicon/Rockchip/RK3576/Drivers/RK3576AcpiPlatformDxe/RK3576AcpiPlatformDxe.inf
  Silicon/Rockchip/RK3576/Drivers/Rk806I2cPowerOffDxe/Rk806I2cPowerOffDxe.inf
