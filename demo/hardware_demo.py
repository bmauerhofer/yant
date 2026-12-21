"""Demo: hardware outputs (invented). CORE-SW2 runs warm, ACC-SW3 lost the input power of PS-B,
its memory is nearly full and it has a crash file from November; ACC-SW2 has an old crash file; DC-N9K-1 uses 87 % of
its memory. ACC-SW4 (not polled in the demo) answers in the older IOS style. The WLC reports nothing."""

# ---------------------------------------------------------------- IOS-XE C9500 / C9500 SVL: tables
def _c9500(temp=46, state="Normal"):
    return (
        "Number of Critical alarms:  0\nNumber of Major alarms:     0\n"
        f"Number of Minor alarms:     {0 if state == 'Normal' else 1}\n\n"
        " Slot        Sensor          Current State   Reading        Threshold(Minor,Major,Critical,Shutdown)\n\n"
        " Sensor List:  Environmental Monitoring\n"
        " Sensor           Location          State             Reading\n"
        " Vin              PS0               Normal            229 V AC\n"
        " Vin              PS1               Normal            231 V AC\n"
        f" Temp: Coretemp   R0                {state:<18}{temp} Celsius\n"
        " Temp: Inlet      R0                Normal            29 Celsius\n"
        " Temp: Outlet     R0                Normal            38 Celsius\n\n"
        " Power                                                       Fan States\n"
        " Supply  Model No              Type  Capacity  Status        0     1\n"
        " ------  --------------------  ----  --------  ------------  -----------\n"
        " PS0     C9K-PWR-650WAC-R      ac    650 W     ok            good  good\n"
        " PS1     C9K-PWR-650WAC-R      ac    650 W     ok            good  good\n\n"
        " PS Current Configuration Mode : Combined\n PS Current Operating State    : Combined\n")


# ---------------------------------------------------------------- IOS-XE C9300: lines + table
def _c9300(ps_b="OK              ", ps_b_sys="Good", temp=33):
    b = (f"1B  PWR-C1-715WAC       DCB2244B0B2  {ps_b} {ps_b_sys:<8} Good     715\n" if ps_b else "1B  Not Present\n")
    return (
        "Switch   FAN     Speed   State   Airflow direction\n"
        "---------------------------------------------------\n"
        "  1       1     5440     OK     Front to Back\n"
        "  1       2     5440     OK     Front to Back\n"
        "  1       3     5440     OK     Front to Back\n"
        "FAN PS-1 is OK\nFAN PS-2 is OK\n"
        "Switch 1: SYSTEM TEMPERATURE is OK\n"
        f"Inlet Temperature Value: {temp} Degree Celsius\nTemperature State: GREEN\n"
        "Yellow Threshold : 46 Degree Celsius\nRed Threshold    : 56 Degree Celsius\n\n"
        f"Hotspot Temperature Value: {temp + 9} Degree Celsius\nTemperature State: GREEN\n"
        "Yellow Threshold : 105 Degree Celsius\nRed Threshold    : 125 Degree Celsius\n"
        "SW  PID                 Serial#     Status           Sys Pwr  PoE Pwr  Watts\n"
        "--  ------------------  ----------  ---------------  -------  -------  -----\n"
        "1A  PWR-C1-715WAC       DCB2244B0A1  OK              Good     Good     715\n"
        + b + "\n"
        "SW  Status          RPS Name          RPS Serial#  RPS Port#\n"
        "--  -------------   ----------------  -----------  ---------\n"
        "1   <>              <>                <>           <>\n")


# ---------------------------------------------------------------- IOS (older style): lines only
_C9200 = ("FAN is OK\nSYSTEM TEMPERATURE is OK\nSystem Temperature Value: 39 Degree Celsius\n"
          "System Temperature State: GREEN\nYellow Threshold : 60 Degree Celsius\nRed Threshold    : 70 Degree Celsius\n"
          "POWER is OK\nRPS is NOT PRESENT\n")


def _mem(total, pct):
    used = int(total * pct / 100)
    return f"Processor Pool Total: {total:>11} Used: {used:>11} Free: {total - used:>11}\n"


def _dir(files=()):
    head = "Directory of crashinfo:/\n\n"
    rows = "".join(f"{i:>7}  -rw-  {size:>12}  {date} +01:00  {name}\n" for i, (size, date, name) in enumerate(files, 12))
    rows += "     11  drwx          4096  Nov 2 2026 07:10:02 +01:00  tracelogs\n"
    return head + rows + "\n11353194496 bytes total (11277406208 bytes free)\n"


def ios(k):
    """{command: output} for the IOS / IOS-XE demo switch k."""
    env = {"c1": _c9500(), "c2": _c9500(58, "Minor"), "d1": _c9500(41), "a1": _c9300(), "a2": _c9300(temp=35),
           "a3": _c9300(ps_b="No Input Power  ", ps_b_sys="Bad"), "a4": None}[k]
    out = {"show environment all": env if env else "                ^\n% Invalid input detected at '^' marker.\n"}
    if k == "a4":
        out["show environment"] = _C9200
    mem = {"c1": (3427446208, 61), "c2": (3427446208, 58), "d1": (3427446208, 44), "a1": (1452473032, 41),
           "a2": (1452473032, 46), "a3": (1452473032, 92), "a4": (634204928, 52)}[k]
    out["show processes memory | include Processor Pool"] = _mem(*mem)
    if k == "a3":
        out["dir crashinfo:"] = _dir([(1874236, "Nov 12 2026 03:14:52", "crashinfo_RP_00_00_20261112-031452-CET"),
                                      (73421, "Nov 12 2026 03:15:10", "system-report_RP_0_20261112-031510-CET.tar.gz")])
    elif k == "a2":       # an old crash: only a note
        out["dir crashinfo:"] = _dir([(1269911, "Mar 3 2025 04:22:10", "crashinfo_RP_00_00_20250303-042210-CET")])
    elif k == "a4":
        out["dir crashinfo:"] = "%Error opening crashinfo:/ (No such file or directory)\n"
        out["dir flash: | include crashinfo"] = ("    5  -rwx       91221   Mar 3 2025 04:22:10 +01:00  crashinfo_ext\n"
                                                 "    6  drwx         512   Mar 1 2025 00:01:12 +01:00  crashinfo\n")
    else:
        out["dir crashinfo:"] = _dir()
    return out


# ---------------------------------------------------------------- NX-OS
def nx_env(k):
    return (
        "Power Supply:\nVoltage: 12.0 Volts\n"
        "Power                                                      Actual        Actual        Total\n"
        "Supply    Model                    Output     Input         Capacity     Status\n"
        "                                             (Watts )     (Watts )     (Watts )\n"
        "-------  -------------------  -----------  -----------  -----------  -----------\n"
        "1        NXA-PAC-650W-PE          188 W        201 W        650 W     Ok\n"
        "2        NXA-PAC-650W-PE          181 W        196 W        650 W     Ok\n\n"
        "Power Usage Summary:\n--------------------\nPower Supply redundancy mode (configured)                PS-Redundant\n\n"
        "Fan:\n---------------------------------------------------------------------------\n"
        "Fan             Model                Hw     Direction       Status\n"
        "---------------------------------------------------------------------------\n"
        "Fan1(sys_fan1)  NXA-FAN-30CFM-B      --     front-to-back   Ok\n"
        "Fan2(sys_fan2)  NXA-FAN-30CFM-B      --     front-to-back   Ok\n"
        "Fan3(sys_fan3)  NXA-FAN-30CFM-B      --     front-to-back   Ok\n"
        "Fan_in_PS1      --                   --     front-to-back   Ok\n"
        "Fan_in_PS2      --                   --     front-to-back   Ok\n"
        "Fan Zone Speed: Zone 1: 0x5f\nFan Air Filter : NotSupported\n\n"
        "Temperature:\n--------------------------------------------------------------------\n"
        "Module   Sensor        MajorThresh   MinorThres   CurTemp     Status\n"
        "                       (Celsius)     (Celsius)    (Celsius)\n"
        "--------------------------------------------------------------------\n"
        f"1        FRONT           80              70          {31 if k == 'n1' else 30}         Ok\n"
        "1        BACK            70              42          27         Ok\n"
        f"1        CPU             90              80          {44 if k == 'n1' else 42}         Ok\n")


def nx_memory(k):
    total = 24499596
    used = int(total * (0.87 if k == "n1" else 0.63))
    return f"Memory usage:   {total}K total,   {used}K used,   {total - used}K free\n"


NX_CORES = ("VDC  Module  Instance  Process-name     PID       Date(Year-Month-Day Time)\n"
            "---  ------  --------  ---------------  --------  -------------------------\n")
