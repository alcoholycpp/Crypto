CXX = g++
INCLUDE = -I./ -I./include
CXXFLAGS = -Wall -Wextra -std=c++17 $(INCLUDE)

TARGET_DIR = bin
TARGET = main
TESTS_TARGET = UnitTests

ifeq ($(OS),Windows_NT)
  ifeq ($(shell where find 2>NUL),)
    NATIVE_WINDOWS := 1
  endif
endif
 
ifdef NATIVE_WINDOWS
  EXE_EXT  = .exe
  MKDIR_P  = if not exist "$1" mkdir "$1"
  RM_RF    = if exist "$1" rmdir /s /q "$1"
  FIND_CPP = $(patsubst $(CURDIR)/%,./%,$(subst \,/,$(shell dir /s /b *.cpp 2>NUL)))
  FIXPATH  = $(subst /,\,$1)
else
  EXE_EXT  =
  MKDIR_P  = mkdir -p "$1"
  RM_RF    = rm -rf "$1"
  FIND_CPP = $(shell find . -name "*.cpp")
  FIXPATH  = $1
endif



ALL_SRCS := $(shell find . -name "*.cpp")

LIB_SRCS := $(filter-out main.cpp UnitTests.cpp, $(ALL_SRCS))
LIB_OBJS := $(patsubst ./%.cpp, $(TARGET_DIR)/%.o, $(LIB_SRCS))



all: $(TARGET_DIR)/$(TARGET)$(EXE_EXT)
tests: $(TARGET_DIR)/$(TESTS_TARGET)$(EXE_EXT)



$(TARGET_DIR)/$(TARGET)$(EXE_EXT): $(LIB_OBJS) $(TARGET_DIR)/main.o
	$(CXX) $(CXXFLAGS) -o $@ $^ 

$(TARGET_DIR)/$(TESTS_TARGET)$(EXE_EXT): $(LIB_OBJS) $(TARGET_DIR)/UnitTests.o
	$(CXX) $(CXXFLAGS) -o $@ $^ 

$(TARGET_DIR)/%.o: ./%.cpp
	@$(call MKDIR_P,$(call FIXPATH,$(dir $@)))
	$(CXX) $(CXXFLAGS) -c $< -o $@ -maes



clean:
	@echo "clean project"
	-@$(call RM_RF,$(call FIXPATH,$(TARGET_DIR)))
	@echo "clean completed"
# 	-rm -rf $(TARGET_DIR)


.PHONY: all tests clean