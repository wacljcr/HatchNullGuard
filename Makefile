# HatchNullGuard — Muse from Meta (com.facebook.hatch) objc_retain 空 isa 兜底补丁
# 双切片 arm64 + arm64e；rootless / roothide 通用
TARGET := iphone:clang:14.5:14.0
ARCHS = arm64 arm64e
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = HatchNullGuard
HatchNullGuard_FILES = Sources/Tweak.c
HatchNullGuard_CFLAGS = -O2 -Wall -w
HatchNullGuard_CODESIGN_FLAGS = -S

include $(THEOS_MAKE_PATH)/tweak.mk
