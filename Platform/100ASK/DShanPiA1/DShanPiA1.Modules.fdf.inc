##
#  DShanPiA1.Modules.fdf.inc: FV_MAIN module list for 100ASK DShanPi A1
#
#  Included by Silicon/Rockchip/RK3576/RK3576.fdf via
#  RK_PLATFORM_FVMAIN_MODULES define in DShanPiA1.dsc.
##

  INF RuleOverride = ACPITABLE  $(PLATFORM_DIRECTORY)/AcpiTables/AcpiTables.inf
  INF Silicon/Rockchip/RK3576/Drivers/RK3576AcpiPlatformDxe/RK3576AcpiPlatformDxe.inf
  INF RuleOverride = DTB  $(PLATFORM_DIRECTORY)/DeviceTree/Mainline.inf
  INF RuleOverride = DTB  $(PLATFORM_DIRECTORY)/DeviceTree/Vendor.inf
  INF $(VENDOR_DIRECTORY)/Drivers/LogoDxe/LogoDxe.inf
  INF Silicon/Rockchip/RK3576/Drivers/Rk806I2cPowerOffDxe/Rk806I2cPowerOffDxe.inf
