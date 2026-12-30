// Port of Android native/mass_upgrade_native.cpp + MassUpgradeHud.java to iOS 8.6.4 (stripped Mach-O).
// Uses ONLY game-native screens, transitions, buttons, and dialogs (no UIKit modals).
// Every address, vtable index, and struct offset below was verified against Payload/host binary (v8.6.4).
// Online rate limit (STRICT): 8 tool requests / 10 s, permanent ban after 25 refusals / 30 s.
//   - NEVER prefetch ahead
//   - NEVER request on unit selection toggle or Select All
//   - 1 request when a list opens (or Keep changes), 1 when action button is pressed, 1 to apply, 1 to refresh.

#include <atomic>
#include <algorithm>
#include <string>
#include <vector>
#include <unordered_set>
#include <unordered_map>
#include <fcntl.h>
#include <unistd.h>
#include <mach/mach.h>

static BOOL ModIsJapaneseMode(void);
static void OpenQuickTools(void);

namespace mu_ios {

static inline bool IsJa() { return ModIsJapaneseMode() != NO; }

static void MuLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
static void MuLog(NSString *fmt, ...) {
    if (gLogStartTs == 0) gLogStartTs = CFAbsoluteTimeGetCurrent();
    double elapsed = CFAbsoluteTimeGetCurrent() - gLogStartTs;
    va_list args;
    va_start(args, fmt);
    NSString *raw = [[NSString alloc] initWithFormat:fmt arguments:args];
    va_end(args);
    NSString *msg = [NSString stringWithFormat:@"[+%6.3fs] %@", elapsed, raw];
    NSLog(@"[" CFG_BRAND "EN] %@", msg);
    static std::string sLogPath;
    if (sLogPath.empty()) {
        NSArray *paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        if (paths.count > 0) {
            NSString *p = [paths[0] stringByAppendingPathComponent:@"" CFG_BRAND_LOWER "_http.log"];
            if (p.UTF8String) sLogPath = p.UTF8String;
        }
    }
    if (!sLogPath.empty()) {
        NSString *line = [msg stringByAppendingString:@"\n"];
        const char *utf8 = line.UTF8String;
        if (utf8) {
            int fd = open(sLogPath.c_str(), O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (fd >= 0) {
                (void)write(fd, utf8, strlen(utf8));
                close(fd);
            }
        }
    }
    if (gLogQueue) {
        dispatch_async(gLogQueue, ^{
            if (!gLogLines) gLogLines = [NSMutableArray array];
            [gLogLines addObject:msg];
            if (gLogLines.count > 2000) [gLogLines removeObjectAtIndex:0];
        });
    }
}

constexpr int kTagOwned = 0x4F574E44; // "OWND"

// Verified host 8.6.4 addresses (unslid; add mu_slide()).
constexpr uintptr_t kOwnedUnitsGlobal      = 0x102a31d18; // AtVec<void*>*
constexpr uintptr_t kPuchiMedalsGlobal     = 0x102a3188c; // int32_t PlayerModel::ghosts (0x102a31700 + 0x18c)
constexpr uintptr_t kWinSizeGlobal         = 0x102a336d8; // Size {w, h}
constexpr uintptr_t kHeaderGlobal          = 0x1028d29e0; // Header**
constexpr uintptr_t kFooterGlobal          = 0x1028d29e8; // Footer**
constexpr uintptr_t kTransitionFlag        = 0x10283793d; // uint8_t
constexpr uintptr_t kTransitionObjGlobal   = 0x102823a60; // DefaultTransition**
constexpr uintptr_t kCcbManagerGlobal      = 0x102a1ae78; // CCBManager singleton storage

// BSS hook pointer table filled at runtime (paired with __TEXT caves in ios/build_ios_ipa.py).
constexpr uintptr_t kHookSlotGsvInitNode   = 0x102a63f00; // bl @ 0x100a26f04 -> cave 0x102340940
constexpr uintptr_t kHookSlotUgmvSetupData = 0x102a63f08; // bl @ 0x100deeba4 -> cave 0x102340954
constexpr uintptr_t kHookSlotUgmvActiveRt  = 0x102a63f10; // bl @ 0x100deebc4, 0x100deefa4 -> cave 0x102340968
constexpr uintptr_t kHookSlotUgmvCreateLst = 0x102a63f18; // bl @ 0x100def074 -> cave 0x10234097c

// Verified vtable addresses & expected targets (unslid).
constexpr uintptr_t kGachaSelectVt         = 0x10240a620;
constexpr uintptr_t kUgmvVt                = 0x1024a7758;
constexpr uintptr_t kUgmvMiVt              = 0x1024a7db8; // MI offset -0x300
constexpr uintptr_t kUgmvListenerVt        = 0x1024a7e18;
constexpr uintptr_t kProjectDataVt         = 0x102487c90;
constexpr uintptr_t kScaleAnimeBtnVt       = 0x102483fe8;

constexpr uintptr_t kExpGsvInitNode        = 0x100bd0d38;
constexpr uintptr_t kExpUgmvSetupData      = 0x100d0dfbc;
constexpr uintptr_t kExpUgmvActiveRoot     = 0x100d0fcf8;
constexpr uintptr_t kExpUgmvCreateList     = 0x1007b98ac;
constexpr uintptr_t kExpUgmvDestroy        = 0x100dee8e4; // ug_vt[1]   (+0x008)
constexpr uintptr_t kExpUgmvOnEnter        = 0x100dee8f8; // ug_vt[100] (+0x320)
constexpr uintptr_t kExpUgmvUpdate         = 0x100476d50; // ug_vt[123] (+0x3d8)
constexpr uintptr_t kExpUgmvDelegateTouch  = 0x100def83c; // mi[5]      (+0x028)
constexpr uintptr_t kExpListenerTouchEnded = 0x100df01c4; // listener[4](+0x020)
constexpr uintptr_t kExpListenerTouchPress = 0x10002b1a4; // listener[6](+0x030)

// Verified direct function addresses (unslid).
constexpr uintptr_t kFnOperatorNew         = 0x101e63108;
constexpr uintptr_t kFnSpriteCreate        = 0x1004d5bb4;
constexpr uintptr_t kFnRetain              = 0x100521124;
constexpr uintptr_t kFnRelease             = 0x100521134;
constexpr uintptr_t kFnScheduleUpdate      = 0x100476a38; // Node::scheduleUpdate (NOT 0x100476b3c unscheduleUpdate)
constexpr uintptr_t kFnConvertToWorld      = 0x1004776e8; // sret x8 Vec2(const Vec2&)
constexpr uintptr_t kFnTouchGetLocation    = 0x100507cec; // sret x8 Vec2 Touch::getLocation() const
constexpr uintptr_t kFnPlayerSetupTail     = 0x100d0e124; // loadImage + setup_event tail of Player::Setup
constexpr uintptr_t kFnNodeFind            = 0x100da73e4; // SpriteStudioNode::Find
constexpr uintptr_t kFnGetButton           = 0x1006a804c; // SpriteStudioNode::Get<Button>(Node*)
constexpr uintptr_t kFnGetLabel            = 0x10066f1ec; // SpriteStudioNode::Get<Label>
constexpr uintptr_t kFnSsLabelSetString    = 0x100c7389c; // CnmLib::SpriteStudioEngine::Label::setString
constexpr uintptr_t kFnCellInfoCreate      = 0x100d1343c; // CellInfo::create
constexpr uintptr_t kFnScrollCleanList     = 0x1007ba440; // SpriteStudioScrollRect::CleanList
constexpr uintptr_t kFnGridCtor            = 0x10068f1f8; // RecycleThumbnailTableImpl::ctor
constexpr uintptr_t kFnGridInit            = 0x10068f554; // RecycleThumbnailTableImpl::init
constexpr uintptr_t kFnStdFunctionAssign   = 0x10068f354; // std::function assign; 1st arg is the std::function field address, NOT the grid
constexpr uintptr_t kFnGridUpdate          = 0x100691194; // RecycleThumbnailTableImpl::update
constexpr uintptr_t kFnUnitBaseId          = 0x100dc4d1c;
constexpr uintptr_t kFnUnitRarity          = 0x100dd3218;
constexpr uintptr_t kFnUnitSeq             = 0x100dd16c8;
constexpr uintptr_t kFnThumbModelCreate    = 0x10126462c; // ThumbnailViewModel::create
constexpr uintptr_t kFnThumbDraw           = 0x1010b5a94; // setIconThumbnail_PC002_UP
constexpr uintptr_t kFnThumbInfo           = 0x1010b68f4; // setIconThumbnail_PC002_UP_INFO
constexpr uintptr_t kFnPlayerGetInstance   = 0x1013032f0;
constexpr uintptr_t kFnSetBit              = 0x1012f74a4; // void setBit(int) — single arg on iOS!
constexpr uintptr_t kFnHeaderUpdateBit     = 0x101161b1c; // void Header::updateBit(Header*)
constexpr uintptr_t kFnUnitDetailCreate    = 0x1007abe48; // (unit, &param) — 2 args on iOS!
constexpr uintptr_t kFnUgmvCreate          = 0x100df0854;
constexpr uintptr_t kFnPushTo              = 0x100c5c950;
constexpr uintptr_t kFnTutorialOnTouch     = 0x100b58918;
constexpr uintptr_t kFnHeaderSetCaption    = 0x10116327c;
constexpr uintptr_t kFnFooterSetTips       = 0x100b2bdf0;
constexpr uintptr_t kFnCcbInit             = 0x1012c2100;
constexpr uintptr_t kFnCcbReadFile         = 0x100679c60; // (kCcbManagerGlobal, const char*)
constexpr uintptr_t kFnSetSystemTextColor  = 0x10086cafc;
constexpr uintptr_t kFnShowOneButton       = 0x100ca82ac;
constexpr uintptr_t kFnShowTwoButton       = 0x100ca8400;
constexpr uintptr_t kFnPskCreate           = 0x101091ccc;
constexpr uintptr_t kFnPskGetStatus        = 0x101091d2c;
constexpr uintptr_t kFnEnhKeeperCreate     = 0x100c4e9ac; // UnitEnhanceKeeper* create() (autoreleased)
constexpr uintptr_t kFnEnhSetBase          = 0x100c4ec10; // void setBaseUnit(keeper, unit)
constexpr uintptr_t kFnEnhAddMaterial      = 0x100c4ec54; // void addMaterial(keeper, unit)
constexpr uintptr_t kFnEnhSuccess          = 0x100c51624; // void successEnhance(keeper, reply)
constexpr uintptr_t kFnRemoveUnit          = 0x101304f54; // void removeUnit(unit)
constexpr uintptr_t kFnGetUserDb           = 0x1009a9d14; // SQLiteManager* ()
constexpr uintptr_t kFnDeleteValuesFolder  = 0x100dd21b8; // void deleteValuesInFolder(mgr, int seq)
constexpr uintptr_t kFnJsonParse           = 0x100cc3dfc; // json* parse(const char*, const char** err)
constexpr uintptr_t kFnJsonToValueMap      = 0x100dea298; // void jsonToValueMap(json*, map*)
constexpr uintptr_t kFnJsonDelete          = 0x100cc33f8; // void jsonDelete(json*)
constexpr uintptr_t kFnDestroyValueMap     = 0x1004d1274; // void ~ValueMap(map*)
constexpr uintptr_t kFnUnitGetLevel        = 0x100dc4ee0; // int UnitModel::getLevel(unit)
constexpr uintptr_t kFnUnitGetBug          = 0x100dd1f00; // int UnitModel::getBug(unit) (Luck)
constexpr uintptr_t kFnFriendshipHolder    = 0x1013103c4; // holder* friendshipCombosHolder()
constexpr uintptr_t kFnUnitCreateFromMap   = 0x100dce56c; // UnitModel* (holder, map*, idKey, int, int)
constexpr uintptr_t kFnUnitSetSeq          = 0x100dd259c; // void setSeq(unit, int)
constexpr uintptr_t kFnUnitIsFavorite      = 0x100dd1f74; // bool isFavorite(unit)
constexpr uintptr_t kFnUnitSetFavorite     = 0x100dd2610; // void setFavorite(unit, bool)
constexpr uintptr_t kFnUnitGetCostumeId    = 0x100dd205c; // int64 getCharacterCostumeId(unit)
constexpr uintptr_t kFnUnitSetCostumeId    = 0x100dd031c; // void setCharacterCostumeId(unit, int64)
constexpr uintptr_t kFnUnitUpdateBugAbil   = 0x100dda5cc; // void updateBugAbility(unit, int)
constexpr uintptr_t kFnReplaceUnit         = 0x101304fec; // void replaceUnit(oldUnit, newUnit)
constexpr uintptr_t kFnTeamUpdateMember    = 0x100ec8a2c; // void updateMemberUnitModel(team, newUnit)
constexpr uintptr_t kFnTeamsVec1           = 0x101304d08; // AtVec<void*>* ()
constexpr uintptr_t kFnTeamsVec2           = 0x101304728; // AtVec<void*>* ()
constexpr uintptr_t kFnTeamsVec3           = 0x101304de0; // AtVec<void*>* ()
constexpr uintptr_t kFnTeamsVec4           = 0x1013046bc; // AtVec<void*>* ()
constexpr uintptr_t kFnUnitSave            = 0x100dd0e58; // void save(unit, sqliteManager)
constexpr uintptr_t kFnInsertObtainedUnit  = 0x1012f84c0; // void insertOrUpdateObtainedUnit(int baseId, int luck)
constexpr uintptr_t kFnAddAcqCharacter     = 0x1009030b0; // void addAcquisitionCharacter(holder, firstNode, count)
constexpr uintptr_t kFnUnitGetBtLevel      = 0x100dd1b34; // int getBreakThroughLevel(unit)
constexpr uintptr_t kFnUnitGetBtHp         = 0x100dd1c1c; // int64 getBreakThroughAddHp(unit)
constexpr uintptr_t kFnUnitGetBtAtk        = 0x100dd1c90; // int64 getBreakThroughAddAttack(unit)
constexpr uintptr_t kFnUnitGetBtHeal       = 0x100dd1d04; // int64 getBreakThroughAddHeal(unit)
constexpr uintptr_t kFnUnitSetBtHp         = 0x100dd2684; // void setBreakThroughAddHp(unit, int64)
constexpr uintptr_t kFnUnitSetBtAtk        = 0x100dd26f8; // void setBreakThroughAddAttack(unit, int64)
constexpr uintptr_t kFnUnitSetBtHeal       = 0x100dd276c; // void setBreakThroughAddHeal(unit, int64)

// Verified struct offsets (iOS 8.6.4).
constexpr size_t kOwner            = 0x28;  // SpriteStudioNode / Root -> cocos2d::Node*
constexpr size_t kVisible          = 0x88;  // SpriteStudioNode visible uint8
constexpr size_t kCell             = 0x120; // CellInfo data inside SpriteStudioNode
constexpr size_t kCellInfo         = 0x128; // CellInfo*
constexpr size_t kCellPlayerRoot   = 0x2b0; // PlayerNode -> SpriteStudioNodeRoot*
constexpr size_t kPlayerNode       = 0x2d0; // Player -> root node
constexpr size_t kPlayerData       = 0x2d8; // Player -> ProjectData*
constexpr size_t kUgmvDelegate     = 0x300; // UnitGrowingMenuView -> IUIInputDelegate
constexpr size_t kUgmvPlayer       = 0x308; // UnitGrowingMenuView -> Player*
constexpr size_t kUgmvListener     = 0x310; // UnitGrowingMenuView -> PlayerEventListener
constexpr size_t kBtnInput         = 0x2a8; // ScaleAnimeUINodeButton -> UIInputComponent
constexpr size_t kBtnSpeedType     = 0x458; // ScaleAnimeUINodeButton -> AnimeSpeedType (2 = fastest)
constexpr size_t kCameraMask       = 0x222; // cocos2d::Node -> uint16_t camera mask
constexpr size_t kPskDelegate      = 0x28;  // PlayerStatusKeeper -> Delegate*
constexpr size_t kGridSize         = 0x158; // sizeof(RecycleThumbnailTableImpl)
constexpr size_t kGridEntriesBegin = 0x20;  // Entry**
constexpr size_t kGridEntriesEnd   = 0x28;  // Entry**
constexpr size_t kGridOnVisibleFn  = 0x58;  // std::function onVisible callback field inside RecycleThumbnailTableImpl
constexpr size_t kEntryVisible     = 0x08;  // uint8_t
constexpr size_t kEntryCell        = 0x10;  // PlayerNode*
constexpr size_t kThumbSelected    = 0x30;  // uint8_t (1 = selected, 0 = normal)

constexpr int kRow          = 5;
constexpr int kLevelLimit   = 300;
constexpr int kAwakenLimit  = 100;
constexpr int kSkillLimit   = 100;
constexpr int kLimitLimit   = 100;
constexpr int kLockLimit    = 300;
constexpr int kKindCount    = 9;
constexpr int kStatusUnits  = 3;
constexpr int kStatusItems  = 5;
constexpr int kOkButtonId   = 0x65;
constexpr float kCaptionW   = 196.0f;
static float g_btn_y        = 212.0f;
static float g_bar_top      = 262.0f;

enum Kind { kMerge = 0, kLevel = 1, kSell = 2, kAwaken = 3, kSkill = 4, kLimit = 5, kLock = 6, kUnlock = 7, kQuick = 8 };  // kQuick only opens the Quick Tools screen

static inline size_t SelectionLimitFor(int kind, size_t listSize) {
    if (kind == kLevel)  return std::min<size_t>(listSize, kLevelLimit);
    if (kind == kAwaken) return std::min<size_t>(listSize, kAwakenLimit);
    if (kind == kSkill)  return std::min<size_t>(listSize, kSkillLimit);
    if (kind == kLimit)  return std::min<size_t>(listSize, kLimitLimit);
    if (kind == kLock || kind == kUnlock) return std::min<size_t>(listSize, kLockLimit);
    return listSize;
}

struct Vec2 { float x, y; };
struct Size { float w, h; };

// Apple arm64 libc++ std::function<...>: 24-byte buffer + callable pointer at +0x18 (total 0x20 bytes).
struct Callable { void **vtable; };
struct Function {
    alignas(8) uint8_t buf[24];
    void *callable;
};
static_assert(sizeof(Function) == 0x20, "std::function size must be 0x20 on iOS arm64 libc++");
static void fn_noop(void *) {}
static void *fn_clone(void *self) { return self; }
static void fn_clone_to(void *self, void *to) { static_cast<Callable *>(to)->vtable = static_cast<Callable *>(self)->vtable; }
#define MU_CALLABLE(name, call) \
    static void *name##_vt[] = { \
        reinterpret_cast<void *>(&fn_noop), \
        reinterpret_cast<void *>(&fn_noop), \
        reinterpret_cast<void *>(&fn_clone), \
        reinterpret_cast<void *>(&fn_clone_to), \
        reinterpret_cast<void *>(&fn_noop), \
        reinterpret_cast<void *>(&fn_noop), \
        reinterpret_cast<void *>(&call), \
        reinterpret_cast<void *>(&fn_noop), \
        reinterpret_cast<void *>(&fn_noop), \
    }; \
    static Callable name = {name##_vt}
static inline Function fn_of(Callable &c) { Function f{}; f.callable = &c; return f; }

static inline intptr_t Slide() {
    static intptr_t s = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = _dyld_get_image_vmaddr_slide(0); });
    return s;
}
template <typename T> static inline T Addr(uintptr_t va) { return reinterpret_cast<T>(va + (uintptr_t)Slide()); }
template <typename T> static inline T &Field(void *obj, size_t off) { return *reinterpret_cast<T *>(static_cast<uint8_t *>(obj) + off); }
template <typename T> static inline T VCall(void *obj, size_t off) { return reinterpret_cast<T>((*static_cast<void ***>(obj))[off / 8]); }

// cocos2d::Node verified vtable helpers.
static inline void NodeSetScale(void *n, float sx, float sy) { VCall<void(*)(void*,float,float)>(n, 0x090)(n, sx, sy); }
static inline void NodeSetPos(void *n, float x, float y) { VCall<void(*)(void*,float,float)>(n, 0x0c8)(n, x, y); }
static inline const Size *NodeGetSize(void *n) { return VCall<const Size*(*)(void*)>(n, 0x168)(n); }
static inline void NodeSetVisible(void *n, bool v) { VCall<void(*)(void*,bool)>(n, 0x170)(n, v); }
// addChild(child, z, tag) overwrites the child's tag: a tag set before this call is lost.
static inline void NodeAddChildZ(void *p, void *c, int z, int tag = -1) { VCall<void(*)(void*,void*,int,int)>(p, 0x218)(p, c, z, tag); }
static inline void *NodeGetChildByTag(void *n, int tag) { return VCall<void*(*)(void*,int)>(n, 0x228)(n, tag); }
static inline void NodeRemove(void *n, bool cleanup) { VCall<void(*)(void*,bool)>(n, 0x278)(n, cleanup); }
static inline void NodeSetTag(void *n, int tag) { VCall<void(*)(void*,int)>(n, 0x2c0)(n, tag); }
static inline const std::string *NodeGetName(void *n) { return VCall<const std::string*(*)(void*)>(n, 0x2c8)(n); }
static inline void NodeSetName(void *n, const std::string &s) { VCall<void(*)(void*,const std::string&)>(n, 0x2d0)(n, s); }
static inline void NodeSetCameraMask(void *n, uint16_t mask, bool applyChildren) {
    VCall<void(*)(void*,uint16_t,bool)>(n, 0x4f0)(n, mask, applyChildren);
}

static inline Vec2 NodeConvertToWorld(void *n, const Vec2 &local) {
    Vec2 out{0, 0};
    if (!n) return out;
    void *fn = Addr<void*>(kFnConvertToWorld);
    __asm__ volatile(
        "mov x8, %0\n"
        "mov x0, %1\n"
        "mov x1, %2\n"
        "blr %3\n"
        :
        : "r"(&out), "r"(n), "r"(&local), "r"(fn)
        : "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","x30",
          "v0","v1","v2","v3","v4","v5","v6","v7",
          "v16","v17","v18","v19","v20","v21","v22","v23","v24","v25","v26","v27","v28","v29","v30","v31",
          "cc","memory");
    return out;
}

static inline Vec2 TouchGetLocation(void *touch) {
    Vec2 out{0, 0};
    if (!touch) return out;
    void *fn = Addr<void*>(kFnTouchGetLocation);
    __asm__ volatile(
        "mov x8, %0\n"
        "mov x0, %1\n"
        "blr %2\n"
        :
        : "r"(&out), "r"(touch), "r"(fn)
        : "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","x30",
          "v0","v1","v2","v3","v4","v5","v6","v7",
          "v16","v17","v18","v19","v20","v21","v22","v23","v24","v25","v26","v27","v28","v29","v30","v31",
          "cc","memory");
    return out;
}

static inline void *SpriteCreate(const std::string &path) { return Addr<void*(*)(const std::string&)>(kFnSpriteCreate)(path); }
static inline void Retain(void *o) { if (o) Addr<void(*)(void*)>(kFnRetain)(o); }
static inline void Release(void *o) { if (o) Addr<void(*)(void*)>(kFnRelease)(o); }
static inline void *YdsNew(size_t sz) { return Addr<void*(*)(size_t)>(kFnOperatorNew)(sz); }
static inline void *NodeFind(void *node, const std::string &name, bool deep) {
    return node ? Addr<void*(*)(void*,const std::string&,bool)>(kFnNodeFind)(node, name, deep) : nullptr;
}
static inline void *Part(void *root, const char *name, bool deep = true) {
    void *owner = root ? Field<void*>(root, kOwner) : nullptr;
    if (!owner) return nullptr;
    std::string s(name);
    return NodeFind(owner, s, deep);
}
static inline void ShowPart(void *root, const char *name, bool on) {
    if (void *p = Part(root, name)) Field<uint8_t>(p, kVisible) = on ? 1 : 0;
}
static inline void SetSsText(void *ssLabel, const char *text) {
    if (!ssLabel || !text) return;
    void *lbl = VCall<void*(*)(void*)>(ssLabel, 0xf8)(ssLabel);
    if (!lbl) return;
    std::string s(text);
    Addr<void(*)(void*,const std::string&)>(kFnSsLabelSetString)(lbl, s);
}
static inline void SetLabel(void *lbl, const std::string &s) {
    if (!lbl) return;
    VCall<void(*)(void*,const std::string&)>(lbl, 0x580)(lbl, s);
}
static inline int ButtonIndex(void *node) {
    void *b = node ? Addr<void*(*)(void*)>(kFnGetButton)(node) : nullptr;
    return b ? VCall<int(*)(void*)>(b, 0xe0)(b) : -1;
}
static inline std::string NameOf(void *node) {
    const std::string *s = node ? NodeGetName(node) : nullptr;
    return s ? *s : std::string();
}
static inline bool IsTransitioning() {
    if (*Addr<uint8_t*>(kTransitionFlag)) return true;
    void *tr = *Addr<void**>(kTransitionObjGlobal);
    if (!tr) return false;
    return Field<void*>(tr, 0x338) != nullptr || Field<void*>(tr, 0x340) != nullptr;
}
static inline int64_t UnitBase(void *u) { return Addr<int64_t(*)(void*)>(kFnUnitBaseId)(u); }
static inline int UnitRarity(void *u) { return Addr<int(*)(void*)>(kFnUnitRarity)(u); }
static inline int UnitSeq(void *u) { return Addr<int(*)(void*)>(kFnUnitSeq)(u); }

static bool g_ready = false;
static bool g_reloading = false;
static int g_reload_stage = 0; // 0=idle, kStatusUnits, kStatusItems
static bool g_busy = false;
static bool g_any_in_flight = false;
static bool g_lists_in_flight = false;
static bool g_lists_disabled = false;
static bool g_keep_blocking = false;
static bool g_waiting_lists_for_open = false;
static bool g_pending_action = false;
static bool g_apply_lists_pending = false;
static bool g_delta_busy = false;
static bool g_items_refresh_only = false;
static bool g_awaken_supported = true;
static bool g_skill_supported = true;
static bool g_extra_supported = true;  // Limit Break, Lock and Unlock
static double g_reload_start_ts = 0.0;
static bool g_long_pressed = false;
static bool g_detail_seen = false;
static int g_keep = 1;
static int g_confirm_kind = 0;
static int g_seq_gen = 0;
static int g_lists_gen = 0;
static NSDictionary *g_confirm_values = nil;
static uint64_t g_reload_token = 0;
constexpr double kListsCacheTtl = 60.0;
struct ListsCache {
    bool valid = false;
    bool failed = false;
    bool from_apply_delta = false;
    int keep = 0;
    double ts = 0.0;
    size_t box_count = 0;
    int box_last_seq = 0;
    std::vector<int> lists[kKindCount];
};
struct DeltaUpdateItem {
    int seq = 0;
    int exp_level = -1;
    int exp_bug = -1;
    int exp_bt = 0;
    std::vector<int> removed;
    std::string reply_json;
    std::string enhanced_json;
    std::vector<int64_t> bt;  // Limit Break bonuses: HP, attack, heal before, then after
    int favorite = -1;        // 0 or 1: only this mark changes
};
struct DeltaState {
    int kind = 0;
    size_t box_before = 0;
    size_t total_removed = 0;
    size_t done_units = 0;
    size_t total_units = 0;
    int unit_logs = 0;
    double start_ts = 0.0;
    double slowest_ms = 0.0;
    std::vector<int> sold;
    size_t sold_idx = 0;
    std::vector<DeltaUpdateItem> updated;
    size_t upd_idx = 0;
};
static DeltaState g_delta;
static ListsCache g_cache;
static std::vector<double> g_req_times;

struct ListState {
    void *view = nullptr;
    void *root = nullptr;
    void *list = nullptr;
    void *grid = nullptr;
    void *all_text = nullptr;
    void *keep_text = nullptr;
    void *go_text = nullptr;
    int kind = kMerge;
    std::vector<int> units;
    std::unordered_set<int> chosen;
};
static void *g_menu_view = nullptr;
static void *g_menu_list = nullptr;
static int g_menu_built_count = 0;
static ListState g_list;
static void *g_shared_from = nullptr;
enum Making { kNone, kMakingMenu, kMakingList };
static Making g_making = kNone;

// Actions that the server does not offer are left out.
static inline bool KindSupported(int kind) {
    if (kind == kAwaken) return g_awaken_supported;
    if (kind == kSkill)  return g_skill_supported;
    return kind < kLimit || g_extra_supported;
}
static inline int MenuKindAtRow(int row) {
    if (row < 0) return -1;
    static const int kOrder[kKindCount] = { kMerge, kLevel, kSkill, kAwaken, kLimit, kSell, kLock, kUnlock, kQuick };
    for (int kind : kOrder) {
        if (KindSupported(kind) && row-- == 0) return kind;
    }
    return -1;
}
static inline int MenuRowCount() {
    int n = 0;
    while (MenuKindAtRow(n) >= 0) ++n;
    return n;
}

// Originals
static void (*orig_gsv_init_node)(void*, void*, int, void*) = nullptr;
static void (*orig_ugmv_setup_data)(void*, const std::string&) = nullptr;
static void *(*orig_ugmv_active_root)(void*, const std::string&) = nullptr;
static void (*orig_ugmv_create_list)(void*, int, const void*) = nullptr;
static void (*orig_ugmv_touch_ended)(void*, void*, void*) = nullptr;
static void (*orig_ugmv_touch_pressed)(void*, void*, void*) = nullptr;
static void (*orig_ugmv_delegate_touch)(void*, void*, void*) = nullptr;
static void (*orig_ugmv_on_enter)(void*) = nullptr;
static void (*orig_ugmv_update)(void*, float) = nullptr;
static void (*orig_ugmv_destroy)(void*) = nullptr;

static inline AtVec<void*> *Box() {
    return g_reloading ? nullptr : Addr<AtVec<void*>*>(kOwnedUnitsGlobal);
}
static void *UnitBySeq(int seq) {
    AtVec<void*> *all = Box();
    if (!all) return nullptr;
    for (void **u = all->begin; u != all->end; ++u) {
        if (*u && UnitSeq(*u) == seq) return *u;
    }
    return nullptr;
}

// ---- Notice / Confirm dialogs (native SimplePatternDialog) ----
static void on_notice_closed(void*, void**, int*) {}
MU_CALLABLE(g_notice_cb, on_notice_closed);

static void ShowNotice(NSString *msg) {
    if (!g_ready || !msg) return;
    std::string m(msg.UTF8String ?: ""), ok("OK");
    Function f = fn_of(g_notice_cb);
    Addr<void*(*)(const std::string&, const std::string&, Function*, void*)>(kFnShowOneButton)(m, ok, &f, nullptr);
}

static void StartApplyConfirmed();
static void on_confirm_answer(void*, void**, int *btn) {
    if (!btn || *btn != kOkButtonId) return;
    StartApplyConfirmed();
}
MU_CALLABLE(g_confirm_cb, on_confirm_answer);

static void ShowConfirm(NSString *msg, NSString *okLabel) {
    if (!g_ready || !msg) return;
    std::string m(msg.UTF8String ?: ""), ok(okLabel.UTF8String ?: "OK"), cancel(IsJa() ? "キャンセル" : "Cancel");
    Function f = fn_of(g_confirm_cb);
    Addr<void*(*)(const std::string&, const std::string&, const std::string&, Function*, void*)>(kFnShowTwoButton)(m, ok, cancel, &f, nullptr);
}

// ---- Formatting & route helpers ----
static NSString *RouteFor(int kind, BOOL apply) {
    if (kind == kMerge)  return apply ? @"private/unit/bulk_enhance" : @"private/unit/bulk_preview";
    if (kind == kLevel)  return apply ? @"private/unit/mass_level_apply" : @"private/unit/mass_level_preview";
    if (kind == kAwaken) return apply ? @"private/unit/mass_awaken_apply" : @"private/unit/mass_awaken_preview";
    if (kind == kSkill)  return apply ? @"private/unit/mass_skill_apply" : @"private/unit/mass_skill_preview";
    if (kind == kLimit)  return apply ? @"private/unit/mass_limit_apply" : @"private/unit/mass_limit_preview";
    if (kind == kLock)   return apply ? @"private/unit/mass_lock_apply" : @"private/unit/mass_lock_preview";
    if (kind == kUnlock) return apply ? @"private/unit/mass_unlock_apply" : @"private/unit/mass_unlock_preview";
    if (kind == kSell)   return apply ? @"private/unit/bulk_sell_dupes_apply" : @"private/unit/bulk_sell_dupes_preview";
    return nil;
}
static const char *ActionVerbCStr(int kind) {
    if (IsJa()) {
        if (kind == kMerge)  return "合成";
        if (kind == kLevel)  return "レベルアップ";
        if (kind == kAwaken) return "覚醒";
        if (kind == kSkill)  return "ワザ強化";
        if (kind == kLimit)  return "限界突破";
        if (kind == kLock)   return "登録";
        if (kind == kUnlock) return "解除";
        if (kind == kSell)   return "売却";
        return "";
    }
    if (kind == kMerge)  return "Merge";
    if (kind == kLevel)  return "Level Up";
    if (kind == kAwaken) return "Awaken";
    if (kind == kSkill)  return "Raise";
    if (kind == kLimit)  return "Limit Break";
    if (kind == kLock)   return "Favorite";
    if (kind == kUnlock) return "Unfavorite";
    if (kind == kSell)   return "Sell";
    return "";
}
static int64_t SumMaterialCount(NSDictionary *p) {
    int64_t total = 0;
    id mats = p[@"materials"];
    if ([mats isKindOfClass:[NSArray class]]) {
        for (id it in (NSArray *)mats) {
            if ([it isKindOfClass:[NSDictionary class]]) {
                id c = ((NSDictionary *)it)[@"count"];
                if ([c respondsToSelector:@selector(longLongValue)]) {
                    total += [c longLongValue];
                }
            }
        }
    }
    return total;
}
static NSString *FmtNum(int64_t n) {
    static NSNumberFormatter *nf = nil;
    if (!nf) {
        nf = [NSNumberFormatter new];
        nf.numberStyle = NSNumberFormatterDecimalStyle;
        nf.locale = [NSLocale localeWithLocaleIdentifier:@"en_US"];
    }
    return [nf stringFromNumber:@(n)] ?: [NSString stringWithFormat:@"%lld", (long long)n];
}
static NSString *FmtCount(int64_t n, NSString *one, NSString *many) {
    return [NSString stringWithFormat:@"%@ %@", FmtNum(n), (n == 1 ? one : many)];
}
static NSString *NewOpId32() {
    NSString *u = [[[NSUUID UUID] UUIDString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
    return [u lowercaseString];
}
static NSDictionary *MergeValues(NSArray<NSNumber*> *excluded, int keep) {
    return @{
        @"options": @{
            @"goals": @[@"luck", @"unit_skill", @"crash_skill", @"ability", @"level"],
            @"keep": @(keep),
            @"material_max_level": @999,
            @"material_max_luck": @99,
            @"include_awakened": @YES,
            @"include_status_tree": @YES,
            @"excluded": excluded ?: @[]
        }
    };
}
static NSString *TranslateServerError(NSString *errMsg) {
    if (!IsJa()) return errMsg.length ? errMsg : @"Could not reach the server.\nPlease try again.";
    if (!errMsg.length) return @"サーバーとの通信に失敗しました。\nもう一度お試しください。";
    if ([errMsg isEqualToString:@"Inventory changed. Please preview again."]) {
        return @"キャラの所持状況が変わりました。\nもう一度リストを確認してください。";
    }
    if ([errMsg isEqualToString:@"No duplicate units found."]) {
        return @"合成できる重複キャラがいません";
    }
    if ([errMsg isEqualToString:@"No extra copies to sell."]) {
        return @"売却できる余りキャラがいません";
    }
    if ([errMsg isEqualToString:@"Insufficient Coins."]) {
        return @"コインが足りません。";
    }
    if ([errMsg isEqualToString:@"Not enough materials or Coins."]) {
        return @"素材またはコインが足りません。";
    }
    if ([errMsg isEqualToString:@"You have no Scrolls for these units."]) {
        return @"このキャラに使える\n巻物がありません。";
    }
    if ([errMsg isEqualToString:@"You have no EXP Tomes for these units."]) {
        return @"このキャラに使える\n強化書がありません。";
    }
    if ([errMsg isEqualToString:@"Could not reach the server.\nPlease try again."]) {
        return @"サーバーとの通信に失敗しました。\nもう一度お試しください。";
    }
    if ([errMsg isEqualToString:@"Please log into the game first, then try again."] ||
        [errMsg isEqualToString:@"Please finish logging into\nthe game first."]) {
        return @"ゲームにログインしてから\nもう一度お試しください。";
    }
    MuLog(@"MU_IOS untranslated server msg: %@", errMsg);
    return @"エラーが発生しました。\nもう一度お試しください。";
}
static NSString *TranslateRewardName(NSString *name) {
    if (!name) return @"";
    if (!IsJa()) return name;
    if ([name containsString:@"Medal"]) return @"極プチメダル";
    if ([name containsString:@"Drop"]) return @"イベントのしずく";
    return name;
}
static NSString *RefusalText(int kind, NSDictionary *p) {
    if (kind == kLevel && [p[@"characters"] intValue] == 0) {
        return IsJa() ? @"このキャラに使える\n強化書がありません。" : @"You have no EXP Tomes for\nthese characters.";
    }
    if (kind == kLimit && [p[@"characters"] intValue] == 0) {
        return IsJa() ? @"素材またはコインが足りません。" : @"Not enough materials or Coins.";
    }
    if (kind == kSkill && [p[@"characters"] intValue] == 0) {
        return IsJa() ? @"このキャラに使える\n巻物がありません。" : @"You have no Scrolls for\nthese characters.";
    }
    if (kind == kAwaken && [p[@"count"] intValue] == 0) {
        return IsJa() ? @"素材またはコインが足りません。" : @"Not enough materials or Coins.";
    }
    if ((kind == kMerge && [p[@"consumed"] intValue] == 0) || (kind == kSell && [p[@"count"] intValue] == 0)) {
        return IsJa() ? @"変更できるものがありません。" : @"Nothing to change.";
    }
    if (p[@"affordable"] && ![p[@"affordable"] boolValue]) {
        return IsJa()
            ? [NSString stringWithFormat:@"コインが足りません。\n必要コイン：%@\n所持コイン：%@",
               FmtNum([p[@"cost"] longLongValue]), FmtNum([p[@"coins"] longLongValue])]
            : [NSString stringWithFormat:@"Not enough Coins.\nCost: %@\nYou have: %@",
               FmtNum([p[@"cost"] longLongValue]), FmtNum([p[@"coins"] longLongValue])];
    }
    return nil;
}
static NSString *QuestionText(int kind, NSDictionary *p) {
    if (kind == kMerge) {
        return IsJa()
            ? [NSString stringWithFormat:@"重複キャラ %@体を\n%@体のキャラに合成しますか？\n\n消費コイン：%@",
               FmtNum([p[@"consumed"] longLongValue]),
               FmtNum([p[@"characters"] longLongValue]),
               FmtNum([p[@"cost"] longLongValue])]
            : [NSString stringWithFormat:@"Merge %@ into\n%@?\n\nCost: %@ Coins",
               FmtCount([p[@"consumed"] longLongValue], @"dupe", @"dupes"),
               FmtCount([p[@"characters"] longLongValue], @"character", @"characters"),
               FmtNum([p[@"cost"] longLongValue])];
    }
    if (kind == kLevel) {
        int64_t none = [p[@"without_books"] longLongValue];
        if (IsJa()) {
            NSString *base = [NSString stringWithFormat:@"%@体のキャラを\nレベルアップしますか？\n\n使用する強化書：%@冊\n消費コイン：%@",
                              FmtNum([p[@"characters"] longLongValue]),
                              FmtNum([p[@"books_used"] longLongValue]),
                              FmtNum([p[@"cost"] longLongValue])];
            if (none > 0) base = [base stringByAppendingFormat:@"\n強化書が足りないキャラ：%@体", FmtNum(none)];
            return base;
        }
        NSString *base = [NSString stringWithFormat:@"Level up %@?\n\nEXP Tomes used: %@\nCost: %@ Coins",
                          FmtCount([p[@"characters"] longLongValue], @"character", @"characters"),
                          FmtNum([p[@"books_used"] longLongValue]),
                          FmtNum([p[@"cost"] longLongValue])];
        if (none > 0) base = [base stringByAppendingFormat:@"\n%@ more would get no Tomes", FmtNum(none)];
        return base;
    }
    if (kind == kLock || kind == kUnlock) {
        int64_t n = [p[@"characters"] longLongValue];
        if (IsJa()) return [NSString stringWithFormat:(kind == kLock ? @"%@体のキャラを\nお気に入りに登録しますか？" : @"%@体のキャラの\nお気に入りを解除しますか？"), FmtNum(n)];
        return [NSString stringWithFormat:(kind == kLock ? @"Add %@\nto Favorites?\n\nThey can't be sold or used\nas material." : @"Remove %@\nfrom Favorites?\n\nThey can be sold or used\nas material again."),
                FmtCount(n, @"character", @"characters")];
    }
    if (kind == kLimit) {
        int64_t none = [p[@"without_items"] longLongValue], doors = [p[@"doors_used"] longLongValue];
        int64_t panels = [p[@"panels"] longLongValue], used = [p[@"materials_used"] longLongValue], n = [p[@"characters"] longLongValue];
        bool ja = IsJa();
        NSMutableString *s = ja ? [NSMutableString stringWithFormat:@"%@体のキャラを限界突破しますか？\n", FmtNum(n)]
                                : [NSMutableString stringWithFormat:@"Limit Break %@?\n", FmtCount(n, @"character", @"characters")];
        if (doors > 0)  [s appendFormat:(ja ? @"\n使用する扉：%@個" : @"\nDoors used: %@"), FmtNum(doors)];
        if (panels > 0) [s appendFormat:(ja ? @"\n開放するパネル：%@枚" : @"\nPanels opened: %@"), FmtNum(panels)];
        if (used > 0)   [s appendFormat:(ja ? @"\nパネル素材：%@個" : @"\nPanel materials used: %@"), FmtNum(used)];
        [s appendFormat:(ja ? @"\n消費コイン：%@" : @"\nCost: %@ Coins"), FmtNum([p[@"cost"] longLongValue])];
        if (none > 0)   [s appendFormat:(ja ? @"\n素材・コイン不足：%@体" : @"\n%@ left out: not enough\nmaterials or Coins"), FmtNum(none)];
        return s;
    }
    if (kind == kSkill) {
        int64_t none = [p[@"without_items"] longLongValue], jewels = [p[@"jewels_used"] longLongValue];
        NSMutableString *s = IsJa()
            ? [NSMutableString stringWithFormat:@"%@体のキャラの\nワザを強化しますか？\n\n使用する巻物：%@個",
               FmtNum([p[@"characters"] longLongValue]), FmtNum([p[@"scrolls_used"] longLongValue])]
            : [NSMutableString stringWithFormat:@"Raise the skills of\n%@?\n\nScrolls used: %@",
               FmtCount([p[@"characters"] longLongValue], @"character", @"characters"), FmtNum([p[@"scrolls_used"] longLongValue])];
        if (jewels > 0) {
            if (IsJa()) [s appendFormat:@"\n使用する宝玉：%@個", FmtNum(jewels)];
            else [s appendFormat:@"\nJewels used: %@", FmtNum(jewels)];
        }
        if (IsJa()) [s appendFormat:@"\n消費コイン：%@", FmtNum([p[@"cost"] longLongValue])];
        else [s appendFormat:@"\nCost: %@ Coins", FmtNum([p[@"cost"] longLongValue])];
        if (none > 0) {
            if (IsJa()) [s appendFormat:@"\n巻物が足りないキャラ：%@体", FmtNum(none)];
            else [s appendFormat:@"\n%@ more would get no Scrolls", FmtNum(none)];
        }
        return s;
    }
    if (kind == kAwaken) {
        int64_t cnt = [p[@"count"] longLongValue];
        int64_t cost = [p[@"cost"] longLongValue];
        int64_t matsUsed = SumMaterialCount(p);
        int64_t leftOut = [p[@"lack_materials"] longLongValue] + [p[@"lack_coins"] longLongValue];
        if (IsJa()) {
            NSString *base = [NSString stringWithFormat:@"%@体のキャラを覚醒しますか？\n\n消費コイン：%@\n消費素材：%@個\n\n覚醒後はLv.1になります。",
                              FmtNum(cnt), FmtNum(cost), FmtNum(matsUsed)];
            if (leftOut > 0) base = [base stringByAppendingFormat:@"\n素材・コイン不足：%@体", FmtNum(leftOut)];
            return base;
        }
        NSString *base = [NSString stringWithFormat:@"Awaken %@?\n\nCost: %@ Coins\nMaterials used: %@\n\nThey go back to Lv. 1.",
                          FmtCount(cnt, @"character", @"characters"), FmtNum(cost), FmtNum(matsUsed)];
        if (leftOut > 0) base = [base stringByAppendingFormat:@"\n%@ left out: not enough\nmaterials or Coins", FmtNum(leftOut)];
        return base;
    }
    if (kind == kSell) {
        NSMutableString *s = IsJa()
            ? [NSMutableString stringWithFormat:@"%@体のキャラを売却しますか？\n\n入手コイン：%@\n入手プチメダル：%@",
               FmtNum([p[@"count"] longLongValue]),
               FmtNum([p[@"bits"] longLongValue]),
               FmtNum([p[@"ghosts"] longLongValue])]
            : [NSMutableString stringWithFormat:@"Sell %@?\n\nYou get %@ Coins\nand %@ Puchi Medals",
               FmtCount([p[@"count"] longLongValue], @"extra copy", @"extra copies"),
               FmtNum([p[@"bits"] longLongValue]),
               FmtNum([p[@"ghosts"] longLongValue])];
        NSArray *items = [p[@"items"] isKindOfClass:[NSArray class]] ? p[@"items"] : nil;
        for (NSUInteger i = 0; i < items.count && i < 2; i++) {
            NSDictionary *it = items[i];
            if ([it isKindOfClass:[NSDictionary class]]) {
                NSString *rname = TranslateRewardName(it[@"name"]);
                if (IsJa()) {
                    [s appendFormat:@"\n%@：%@", rname, FmtNum([it[@"count"] longLongValue])];
                } else {
                    [s appendFormat:@"\n%@ x%@", rname, FmtNum([it[@"count"] longLongValue])];
                }
            }
        }
        return s;
    }
    return @"";
}

// ---- OWNED badge on GachaSelectView ----
static bool IsOwned5Plus(void *view, int index, int64_t base_id) {
    static std::unordered_set<int64_t> ids;
    static void *last_view = nullptr;
    static void **last_begin = nullptr;
    static void **last_end = nullptr;
    static void *last_tail = nullptr;
    AtVec<void*> *all = Box();
    if (!all) return false;
    void *tail = (all->end > all->begin) ? all->end[-1] : nullptr;
    if (index == 0 || view != last_view || all->begin != last_begin || all->end != last_end || tail != last_tail) {
        ids.clear();
        for (void **u = all->begin; u != all->end; ++u) {
            if (*u && UnitRarity(*u) >= 5) ids.insert(UnitBase(*u));
        }
        last_view = view; last_begin = all->begin; last_end = all->end; last_tail = tail;
    }
    return ids.count(base_id) != 0;
}

static void hook_gsv_init_node(void *view, void *cell, int index, void *unit) {
    orig_gsv_init_node(view, cell, index, unit);
    void *orb = cell ? Part(cell, "ico_type_000_000") : nullptr;
    void *node = orb ? Field<void*>(orb, kOwner) : nullptr;
    if (!node) return;
    while (void *old = NodeGetChildByTag(node, kTagOwned)) NodeRemove(old, true);  // cards are reused while scrolling
    if (!unit || !view || *static_cast<void**>(view) != Addr<void*>(kGachaSelectVt)) return;
    if (UnitRarity(unit) < 5 || !IsOwned5Plus(view, index, UnitBase(unit))) return;
    std::string img("mass_upgrade_ui/badge_owned.png");
    void *badge = SpriteCreate(img);
    if (!badge) {
        MuLog(@"MU_IOS badge_owned.png missing");
        return;
    }
    NodeSetScale(badge, 0.8f, 0.8f);
    NodeSetPos(badge, 86.0f, 3.0f);
    NodeAddChildZ(node, badge, 999, kTagOwned);
}

// ---- Row & UI text ----
struct RowText { const char *title, *text, *icon; };
static const RowText kEntryEn = {"Mass Upgrade", "Merge dupes, level up units and sell\nextra copies all at once", "ico_com_001"};
static const RowText kEntryJa = {"一括育成", "重複キャラの合成、レベルアップ、\n売却をまとめて行えます", "ico_com_001"};
static const RowText kRowsEn[kKindCount] = {
    {"Merge Dupes", "Combine extra copies to raise Luck\nand skills", "ico_com_006"},
    {"Level Up", "Level up many characters with your\nEXP Tomes", "ico_com_001"},
    {"Sell Extras", "Sell Lv. 1 copies of characters you\nown at 99 Luck", "ico_com_002"},
    {"Awaken", "Awaken max level characters\nall at once", "ico_training_001"},
    {"Raise Skills", "Raise the skills of many characters\nwith your Scrolls and Jewels", "ico_group_005"},
    {"Limit Break", "Limit Break many characters and open\ntheir panels with your materials", "ico_release_000"},
    {"Favorite", "Protect many characters from being\nsold or used as material", "ico_team_005"},
    {"Unfavorite", "Remove many characters from\nyour Favorites", "ico_team_009"},
    {"Quick Tools", "Use all tickets, max exchange, copy\nteams and find characters", "ico_menu_002"},
};
static const RowText kRowsJa[kKindCount] = {
    {"重複キャラ合成", "同じキャラを合成して\n運やワザを強化します", "ico_com_006"},
    {"一括レベルアップ", "強化書を使って\nまとめてレベルアップします", "ico_com_001"},
    {"余りキャラ売却", "運99のキャラを所持している場合に\n余ったLv.1のキャラを売却します", "ico_com_002"},
    {"一括覚醒", "最大レベルのキャラを\nまとめて覚醒します", "ico_training_001"},
    {"一括ワザ強化", "巻物と宝玉を使って\nまとめてワザを強化します", "ico_group_005"},
    {"一括限界突破", "素材を使ってまとめて限界突破し\nパネルも開放します", "ico_release_000"},
    {"一括お気に入り登録", "売却や合成に使われないように\nまとめて登録します", "ico_team_005"},
    {"一括お気に入り解除", "キャラのお気に入りを\nまとめて解除します", "ico_team_009"},
    {"クイックツール", "チケット、交換、チームコピー、\n入手先の検索ができます", "ico_menu_002"},
};
static const char *const kTipsEn[kKindCount] = {
    "Choose the characters to merge dupes into. Long press a character to view its details.",
    "Choose the characters to level up. Long press a character to view its details.",
    "Choose the extra copies to sell. Long press a character to view its details.",
    "Choose the characters to awaken. Long press a character to view its details.",
    "Choose the characters whose skills to raise. Long press a character to view its details.",
    "Choose the characters to Limit Break. Long press a character to view its details.",
    "Choose the characters to add to Favorites. Long press a character to view its details.",
    "Choose the characters to remove from Favorites. Long press a character to view its details.",
    "",
};
static const char *const kTipsJa[kKindCount] = {
    "合成先のキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "レベルアップするキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "売却するキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "覚醒するキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "ワザを強化するキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "限界突破するキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "お気に入りに登録するキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "お気に入りを解除するキャラを選んでください。キャラを長押しで詳細を確認できます。",
    "",
};
static const char *const kEmptyEn[kKindCount] = {
    "No dupes to merge right now",
    "Every character is at max level",
    "No extra copies to sell right now",
    "No characters ready to awaken",
    "No skills to raise right now",
    "No characters to Limit Break right now",
    "Every character is a Favorite",
    "No Favorites",
    "",
};
static const char *const kEmptyJa[kKindCount] = {
    "合成できる重複キャラがいません",
    "レベルアップできるキャラがいません",
    "売却できる余りキャラがいません",
    "覚醒できるキャラがいません",
    "ワザを強化できるキャラがいません",
    "限界突破できるキャラがいません",
    "登録できるキャラがいません",
    "お気に入りのキャラがいません",
    "",
};
static inline const RowText &EntryRow() { return IsJa() ? kEntryJa : kEntryEn; }
static inline const RowText &KindRow(int k) {
    if (k < 0 || k >= kKindCount) k = kMerge;
    return (IsJa() ? kRowsJa : kRowsEn)[k];
}
static inline const char *KindTip(int k) {
    if (k < 0 || k >= kKindCount) k = kMerge;
    return (IsJa() ? kTipsJa : kTipsEn)[k];
}
static inline const char *KindEmpty(int k) {
    if (k < 0 || k >= kKindCount) k = kMerge;
    return (IsJa() ? kEmptyJa : kEmptyEn)[k];
}
static inline const char *MenuTip() { return IsJa() ? "複数のキャラをまとめて育成・売却できます。" : "Upgrade many characters at once."; }

static void FillRow(void *row, const RowText &r) {
    if (!row) return;
    void *owner = Field<void*>(row, kOwner);
    if (!owner) return;
    if (void *p = Addr<void*(*)(void*,const std::string&,bool)>(kFnGetLabel)(owner, std::string("txt_l_c_name"), true)) SetSsText(p, r.title);
    if (void *p = Addr<void*(*)(void*,const std::string&,bool)>(kFnGetLabel)(owner, std::string("txt_l_c_text"), true)) SetSsText(p, r.text);
    ShowPart(row, "obj_pl_num_000", false);
    ShowPart(row, "obj_ico_new_000", false);
    void *pic = Part(row, "dummy_00");
    std::string iconPath = std::string("SpriteStudio2/UI/99_parts/png/") + r.icon + ".png";
    void *cell = Addr<void*(*)(const std::string&)>(kFnCellInfoCreate)(iconPath);
    if (!pic || !cell) return;
    if (void *old = Field<void*>(pic, kCellInfo)) Release(old);
    Field<void*>(pic, kCell) = static_cast<uint8_t*>(cell) + 0x28;
    Field<void*>(pic, kCellInfo) = cell;
    Retain(cell);
}

static void *g_game_rows_callable = nullptr;
static void entry_row_fn(void*, void **row, int *index) {
    if (*index == kRow) FillRow(*row, EntryRow());
    else if (g_game_rows_callable) VCall<void(*)(void*,void**,int*)>(g_game_rows_callable, 0x30)(g_game_rows_callable, row, index);
}
static void menu_row_fn(void*, void **row, int *index) {
    int kind = MenuKindAtRow(*index);
    if (kind >= 0) FillRow(*row, KindRow(kind));
}
MU_CALLABLE(g_entry_row_cb, entry_row_fn);
MU_CALLABLE(g_menu_row_cb, menu_row_fn);

static void RebuildMenuRows() {
    if (!g_menu_view || !g_menu_list) return;
    int want = MenuRowCount();
    if (g_menu_built_count == want) return;
    g_menu_built_count = want;
    Function f = fn_of(g_menu_row_cb);
    orig_ugmv_create_list(g_menu_list, want, &f);
    if (void *listOwner = Field<void*>(g_menu_list, kOwner)) {
        NodeSetCameraMask(listOwner, Field<uint16_t>(listOwner, kCameraMask), true);
    }
    MuLog(@"MU_IOS menu rows updated count=%d awaken=%d skill=%d", want, g_awaken_supported ? 1 : 0, g_skill_supported ? 1 : 0);
}

static void SetExtraSupported(bool supported) {
    if (g_extra_supported == supported) return;
    g_extra_supported = supported;
    if (g_menu_view && g_menu_list && !g_list.view) {
        RebuildMenuRows();
    }
}

static void SetSkillSupported(bool supported) {
    if (g_skill_supported == supported) return;
    g_skill_supported = supported;
    if (g_menu_view && g_menu_list && !g_list.view) {
        RebuildMenuRows();
    }
}

static void SetAwakenSupported(bool supported) {
    if (g_awaken_supported == supported) return;
    g_awaken_supported = supported;
    if (g_menu_view && g_menu_list && !g_list.view) {
        RebuildMenuRows();
    }
}

static void hook_ugmv_setup_data(void *player, const std::string &path) {
    void *src = (g_making != kNone && g_shared_from) ? Field<void*>(g_shared_from, kUgmvPlayer) : nullptr;
    void *data = (src && src != player) ? Field<void*>(src, kPlayerData) : nullptr;
    const char *needle = "SpriteStudio2/UI/12_chara/12_chara.ssbn";
    size_t n = strlen(needle);
    if (!data || *static_cast<void**>(data) != Addr<void*>(kProjectDataVt) ||
        path.size() < n || path.compare(path.size() - n, n, needle) != 0 ||
        Field<void*>(player, kPlayerData)) {
        orig_ugmv_setup_data(player, path);
        return;
    }
    if (!Field<void*>(player, kPlayerNode)) VCall<void(*)(void*)>(player, 0x4f8)(player);
    Retain(data);
    Field<void*>(player, kPlayerData) = data;
    Addr<void(*)(void*)>(kFnPlayerSetupTail)(player);
}

static void *hook_ugmv_active_root(void *player, const std::string &name) {
    if (g_making != kMakingList) return orig_ugmv_active_root(player, name);
    std::string sale("12_014_sale_select");
    return g_list.root = orig_ugmv_active_root(player, sale);
}

static void hook_ugmv_create_list(void *list, int count, const void *fnObj) {
    if (g_making == kMakingList) {
        g_list.list = list;
        return;
    }
    if (g_making == kMakingMenu) {
        g_menu_list = list;
        g_menu_built_count = MenuRowCount();
        Function f = fn_of(g_menu_row_cb);
        orig_ugmv_create_list(list, g_menu_built_count, &f);
        return;
    }
    if (count == kRow && fnObj) {
        g_game_rows_callable = Field<void*>(const_cast<void*>(fnObj), 0x18);
        Function f = fn_of(g_entry_row_cb);
        orig_ugmv_create_list(list, kRow + 1, &f);
        g_game_rows_callable = nullptr;
        return;
    }
    orig_ugmv_create_list(list, count, fnObj);
}

// ---- Unit list rendering ----
static void DropPart(void *root, const char *name) {
    if (void *p = Part(root, name, false)) {
        if (void *n = Field<void*>(p, kOwner)) NodeRemove(n, true);
    }
}
static void DrawIcon(void *cell, int index) {
    void *root = cell ? Field<void*>(cell, kCellPlayerRoot) : nullptr;
    if (!root || index < 0 || index >= (int)g_list.units.size()) {
        if (cell) NodeSetVisible(cell, false);
        return;
    }
    void *unit = UnitBySeq(g_list.units[index]);
    NodeSetVisible(cell, unit != nullptr);
    if (!unit) return;
    void *model = Addr<void*(*)(void*,bool)>(kFnThumbModelCreate)(unit, false);
    if (!model) return;
    bool chosen = g_list.chosen.count(g_list.units[index]) != 0;
    Field<uint8_t>(model, kThumbSelected) = chosen ? 1 : 0;
    Addr<void(*)(void*,void*,void*,bool,int,void*,void*,void*)>(kFnThumbDraw)(root, unit, model, true, 2, nullptr, nullptr, nullptr);
    int sortKey = (g_list.kind == kLevel || g_list.kind >= kAwaken) ? 0 : 8; // 0 -> default 6 (level), 8 -> table[7]=14 (luck)
    Addr<void(*)(void*,void*,int,bool)>(kFnThumbInfo)(root, unit, sortKey, true);
}

static bool g_first_cell_logged = false;

static void show_cell_fn(void*, void **cell, int *index) {
    if (!cell || !*cell) return;
    if (*index < 0 || *index >= (int)g_list.units.size()) { NodeSetVisible(*cell, false); return; }
    if (!g_first_cell_logged) {
        g_first_cell_logged = true;
        MuLog(@"MU_IOS first cell drawn index=%d", *index);
    }
    void *root = Field<void*>(*cell, kCellPlayerRoot);
    if (!root) return;
    DropPart(root, "badge_s");
    if (void *badge = Part(root, "badge_l", false)) {
        if (void *icons = Part(badge, "obj_ico_badge_000_00", false)) {
            for (const char *n : {"img_badge_000", "ico_plus_001", "ico_rock_000", "null_icon"}) DropPart(icons, n);
        }
    }
    DropPart(root, "tim_same_000");
    if (void *icons = Part(root, "icon", false)) {
        for (const char *n : {"obj_ico_expup_000", "obj_ico_itemup_000", "obj_ico_pvp_000"}) DropPart(icons, n);
    }
    if (void *btn = Part(root, "img_dummybadge_00")) {
        void *btnComp = Field<void*>(btn, kOwner) ? Addr<void*(*)(void*)>(kFnGetButton)(Field<void*>(btn, kOwner)) : nullptr;
        if (btnComp) VCall<void(*)(void*,int)>(btnComp, 0xe8)(btnComp, *index);
    }
    DrawIcon(*cell, *index);
}
MU_CALLABLE(g_show_cell_cb, show_cell_fn);

static void FitLabel(void *lbl) {
    if (!lbl) return;
    const Size *sz = NodeGetSize(lbl);
    float scale = (sz && sz->w > kCaptionW) ? (kCaptionW / sz->w) : 1.0f;
    NodeSetScale(lbl, scale, scale);
}
static void RefreshButtons() {
    size_t n = g_list.chosen.size();
    size_t all = SelectionLimitFor(g_list.kind, g_list.units.size());
    const char *verb = ActionVerbCStr(g_list.kind);
    if (IsJa()) {
        SetLabel(g_list.all_text, (n > 0 && n >= all) ? "選択クリア" : "全て選択");
        if (g_list.keep_text) SetLabel(g_list.keep_text, std::to_string(g_keep) + "体残す");
        SetLabel(g_list.go_text, n ? (std::string(verb) + " (" + std::to_string(n) + ")") : std::string(verb));
    } else {
        SetLabel(g_list.all_text, (n > 0 && n >= all) ? "Clear" : "Select All");
        if (g_list.keep_text) SetLabel(g_list.keep_text, "Keep " + std::to_string(g_keep));
        SetLabel(g_list.go_text, n ? (std::string(verb) + " (" + std::to_string(n) + ")") : std::string(verb));
    }
    FitLabel(g_list.all_text);
    FitLabel(g_list.go_text);
}
static void RedrawVisible() {
    if (!g_list.grid) return;
    void **beg = Field<void**>(g_list.grid, kGridEntriesBegin);
    void **end = Field<void**>(g_list.grid, kGridEntriesEnd);
    if (!beg || end < beg) return;
    int count = (int)std::min<size_t>((size_t)(end - beg), g_list.units.size());
    for (int i = 0; i < count; ++i) {
        void *e = beg[i];
        if (e && Field<uint8_t>(e, kEntryVisible)) {
            if (void *c = Field<void*>(e, kEntryCell)) DrawIcon(c, i);
        }
    }
}
static void FillList() {
    if (!g_list.view || !g_list.grid || !g_list.list) return;
    int n = (int)g_list.units.size();
    Addr<void(*)(void*)>(kFnScrollCleanList)(g_list.list);
    if (void *listOwner = Field<void*>(g_list.list, kOwner)) {
        NodeSetCameraMask(listOwner, Field<uint16_t>(listOwner, kCameraMask), true);
    }
    int extraRows = (g_btn_y > 232.0f) ? 8 : 4;
    Addr<void(*)(void*,int)>(kFnGridInit)(g_list.grid, n ? ((n + 3) / 4 * 4 + extraRows) : 0);
    g_first_cell_logged = false;
    Function f = fn_of(g_show_cell_cb);
    Addr<void(*)(void*,const Function*)>(kFnStdFunctionAssign)(static_cast<uint8_t*>(g_list.grid) + kGridOnVisibleFn, &f);
    ShowPart(g_list.root, "S_BAR", n > 16);
    ShowPart(g_list.root, "not", n == 0);
    if (n == 0) {
        void *owner = g_list.root ? Field<void*>(g_list.root, kOwner) : nullptr;
        if (owner) {
            if (void *lbl = Addr<void*(*)(void*,const std::string&,bool)>(kFnGetLabel)(owner, std::string("txt_c_c_not"), true)) {
                SetSsText(lbl, KindEmpty(g_list.kind));
            }
        }
    }
    RefreshButtons();
    MuLog(@"MU_IOS list kind=%d count=%d filled", g_list.kind, n);
}

static void *AddButton(const char *file, const char *name, float x, float y, float width) {
    Addr<void(*)()>(kFnCcbInit)();
    void *layer = Addr<void*(*)(void*,const char*)>(kFnCcbReadFile)(Addr<void*>(kCcbManagerGlobal), file);
    if (!layer) { MuLog(@"MU_IOS missing ccbi %s", file); return nullptr; }
    auto getChild = VCall<void*(*)(void*,const std::string&)>(layer, 0x6b8);
    void *label = getChild(layer, std::string("txt_title"));
    if (label) Addr<void(*)(void*,int,bool,bool)>(kFnSetSystemTextColor)(label, 7, true, true);
    float scale = 0.8f;
    if (void *b = getChild(layer, std::string("bt_ok"))) {
        if (*static_cast<void**>(b) == Addr<void*>(kScaleAnimeBtnVt)) {
            Field<int32_t>(b, kBtnSpeedType) = 2;
        }
        void *input = static_cast<uint8_t*>(b) + kBtnInput;
        VCall<void(*)(void*,void*)>(input, 0x110)(input, static_cast<uint8_t*>(g_list.view) + kUgmvDelegate);
        NodeSetName(b, std::string(name));
        const Size *sz = NodeGetSize(b);
        if (sz && sz->w > 40.0f && sz->w < 800.0f) scale = width / sz->w;
    }
    NodeSetScale(layer, scale, scale);
    NodeSetPos(layer, x, y);
    NodeAddChildZ(g_list.view, layer, 60);
    return label;
}

static void RequestMassLists(bool automatic, bool blockKeep);

static void OpenMenu(void *fromView) {
    if (IsTransitioning()) return;
    g_menu_list = nullptr;
    g_menu_built_count = 0;
    g_shared_from = fromView;
    g_making = kMakingMenu;
    g_menu_view = Addr<void*(*)()>(kFnUgmvCreate)();
    g_making = kNone;
    g_shared_from = nullptr;
    if (!g_menu_view) return;
    Function a{}, b{};
    Addr<void(*)(void*,bool,const Function*,const Function*)>(kFnPushTo)(g_menu_view, true, &a, &b);
    MuLog(@"MU_IOS menu opened");
    RequestMassLists(true, false);
}

static void OpenListView(int kind) {
    g_list = ListState();
    g_list.kind = kind;
    g_shared_from = g_menu_view;
    g_making = kMakingList;
    void *view = Addr<void*(*)()>(kFnUgmvCreate)();
    g_making = kNone;
    g_shared_from = nullptr;
    if (!view || !g_list.root || !g_list.list) {
        MuLog(@"MU_IOS failed to create list layout view=%p root=%p list=%p", view, g_list.root, g_list.list);
        g_list = ListState();
        return;
    }
    g_list.view = view;
    MuLog(@"MU_IOS list view created");
    ShowPart(g_list.root, "obj_pl_com_20", false);
    ShowPart(g_list.root, "obj_pl_com_21", false);
    g_list.grid = YdsNew(kGridSize);
    Addr<void(*)(void*,void*)>(kFnGridCtor)(g_list.grid, g_list.list);
    Size *win = Addr<Size*>(kWinSizeGlobal);
    float w = (win && win->w > 100.0f) ? win->w : 640.0f;
    float barY = -1.0f;
    void *footer = *Addr<void**>(kFooterGlobal);
    void *flayer = footer ? Field<void*>(footer, 0x2e0) : nullptr;
    void *bar = flayer ? VCall<void*(*)(void*,const std::string&)>(flayer, 0x6b8)(flayer, std::string("pl_003")) : nullptr;
    if (bar) {
        Vec2 zero{0.0f, 0.0f};
        barY = NodeConvertToWorld(bar, zero).y;
    }
    float y;
    if (bar && barY >= 100.0f && barY <= 300.0f) {
        y = barY + 76.0f;
    } else {
        CGFloat safeBottom = 0.0;
        if (@available(iOS 11.0, *)) {
            UIWindow *kw = [UIApplication sharedApplication].keyWindow;
            if (!kw) kw = [UIApplication sharedApplication].windows.firstObject;
            if (kw) safeBottom = kw.safeAreaInsets.bottom;
        }
        CGFloat screenW = [UIScreen mainScreen].bounds.size.width;
        y = 212.0f + (float)((screenW > 1.0) ? (safeBottom * 640.0 / screenW) : 0.0);
    }
    g_btn_y = y;
    g_bar_top = y + 50.0f;
    std::string shade("SpriteStudio2/UI/99_parts/png/img_bg_mask_001.png");
    if (void *s = SpriteCreate(shade)) {
        float extraSy = (y > 212.0f) ? ((y - 212.0f) / 120.0f) : 0.0f;
        NodeSetScale(s, w / 640.0f, 0.62f + extraSy);
        NodeSetPos(s, w / 2.0f, y - 14.0f);
        NodeAddChildZ(view, s, 50);
    }
    bool merge = (kind == kMerge);
    float btnW = merge ? 190.0f : 210.0f;
    float step = merge ? (btnW + 16.0f) : ((btnW + 30.0f) / 2.0f);
    g_list.all_text = AddButton("99_parts/p_bt_com_000_002.ccbi", "muAll", w / 2.0f - step, y, btnW);
    if (merge) {
        g_list.keep_text = AddButton("99_parts/p_bt_com_000_005.ccbi", "muKeep", w / 2.0f, y, btnW);
        if (g_list.keep_text) NodeSetScale(g_list.keep_text, 1.25f, 1.25f);
    }
    g_list.go_text = AddButton("99_parts/p_bt_com_000_001.ccbi", "muGo", w / 2.0f + step, y, btnW);
    MuLog(@"MU_IOS buttons y=%.0f barY=%.0f", y, barY);
    MuLog(@"MU_IOS buttons added");
    Addr<void(*)(void*)>(kFnScheduleUpdate)(view);
}

// ---- Rate safety & mass_lists cache helpers ----
static int RecentRequestCount(double now) {
    g_req_times.erase(
        std::remove_if(g_req_times.begin(), g_req_times.end(),
                       [now](double t) { return (now - t) >= 10.0; }),
        g_req_times.end());
    return (int)g_req_times.size();
}
static double WaitSecondsForPlayerRequest(double now) {
    int count = RecentRequestCount(now);
    if (count < 7) return 0.0;
    double oldest = g_req_times[count - 7];
    return std::max(0.05, 10.05 - (now - oldest));
}
static void RecordRequestTime() {
    double now = CFAbsoluteTimeGetCurrent();
    RecentRequestCount(now);
    g_req_times.push_back(now);
}
struct BoxSnap { size_t count = 0; int last_seq = 0; };
static BoxSnap CurrentBoxSnap() {
    BoxSnap s{};
    AtVec<void*> *all = Addr<AtVec<void*>*>(kOwnedUnitsGlobal);
    if (!all || !all->begin || all->end < all->begin) return s;
    s.count = (size_t)(all->end - all->begin);
    if (s.count > 0 && all->end[-1]) s.last_seq = UnitSeq(all->end[-1]);
    return s;
}
static bool CacheFreshForKeep(double now) {
    if (g_delta_busy && g_cache.from_apply_delta && !g_cache.failed && g_cache.keep == g_keep) {
        return true;
    }
    if (!g_cache.valid || g_cache.failed || g_cache.keep != g_keep || (now - g_cache.ts) >= kListsCacheTtl) {
        return false;
    }
    BoxSnap cur = CurrentBoxSnap();
    return cur.count == g_cache.box_count && cur.last_seq == g_cache.box_last_seq;
}
static bool IsFallbackError(NSString *errMsg) {
    if (!errMsg.length) return false;
    NSString *lc = errMsg.lowercaseString;
    return [lc containsString:@"not available on the online server"] ||
           [lc containsString:@"tool_action_disabled"] ||
           [lc containsString:@"unknown action"] ||
           [lc containsString:@"invalid action"] ||
           [lc containsString:@"unsupported"] ||
           [lc containsString:@"(403)"] ||
           [lc containsString:@"(400)"];
}
static void ApplyListRowsToView(int kind, const std::vector<int> &rows) {
    (void)kind;
    g_pending_action = false;
    g_list.units = rows;
    g_list.chosen.clear();
    FillList();
}
static int SeqFromObj(id obj) {
    if ([obj respondsToSelector:@selector(intValue)]) return [obj intValue];
    if ([obj isKindOfClass:[NSDictionary class]]) {
        id v = ((NSDictionary *)obj)[@"folder_unit_no"];
        if ([v respondsToSelector:@selector(intValue)]) return [v intValue];
    }
    return 0;
}
static std::vector<int> IntVecFromArray(id obj) {
    std::vector<int> out;
    if (![obj isKindOfClass:[NSArray class]]) return out;
    NSArray *arr = (NSArray *)obj;
    out.reserve(arr.count);
    for (id v in arr) {
        if ([v respondsToSelector:@selector(intValue)]) out.push_back([v intValue]);
    }
    return out;
}

static void FetchListAndShow(int kind, BOOL refresh);
static void RequestActionConfirm();

static void RequestMassLists(bool automatic, bool blockKeep) {
    if (g_lists_disabled || g_reloading) {
        if (blockKeep) g_keep_blocking = false;
        return;
    }
    if (g_lists_in_flight || g_any_in_flight) {
        if (blockKeep) g_keep_blocking = true;
        return;
    }
    double now = CFAbsoluteTimeGetCurrent();
    if (automatic) {
        if (RecentRequestCount(now) >= 5) return;
    } else {
        double wait = WaitSecondsForPlayerRequest(now);
        if (wait > 0.0) {
            if (blockKeep) g_keep_blocking = true;
            int myWaitGen = g_lists_gen;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                if (myWaitGen != g_lists_gen) return;
                RequestMassLists(false, blockKeep);
            });
            return;
        }
    }
    g_lists_in_flight = true;
    g_any_in_flight = true;
    if (blockKeep) g_keep_blocking = true;
    int reqKeep = g_keep;
    BoxSnap reqSnap = CurrentBoxSnap();
    int myGen = ++g_lists_gen;
    RecordRequestTime();
    MuLog(@"MU_IOS lists requested");
    [ModInventoryHud postFullToolAction:@"private/unit/mass_lists"
                                     values:@{@"keep": @(reqKeep)}
                                       opId:nil
                                    timeout:90.0
                                 completion:^(NSDictionary *resp, NSString *errMsg, BOOL isNet) {
        (void)isNet;
        g_any_in_flight = false;
        g_lists_in_flight = false;
        bool stale = (myGen != g_lists_gen);
        if (stale) {
            g_pending_action = false;
            if (g_waiting_lists_for_open && g_list.view && !g_lists_disabled) {
                RequestMassLists(false, true);
            } else {
                g_keep_blocking = false;
            }
            return;
        }
        g_keep_blocking = false;
        if (errMsg || !resp) {
            g_cache.valid = false;
            g_cache.failed = true;
            if (IsFallbackError(errMsg)) {
                g_lists_disabled = true;
                SetAwakenSupported(false);
                SetSkillSupported(false);
                SetExtraSupported(false);
                MuLog(@"MU_IOS mass_lists disabled (fallback): %@", errMsg ?: @"no_resp");
                if (g_waiting_lists_for_open && g_list.view) {
                    g_waiting_lists_for_open = false;
                    if (g_list.kind >= kAwaken) {
                        ApplyListRowsToView(g_list.kind, {});
                        ShowNotice(TranslateServerError(errMsg));
                    } else {
                        FetchListAndShow(g_list.kind, YES);
                    }
                }
                g_pending_action = false;
                return;
            }
            MuLog(@"MU_IOS lists arrived merge=0 level=0 awaken=0 sell=0 err=%@", errMsg ?: @"no_resp");
            if (g_waiting_lists_for_open && g_list.view) {
                g_waiting_lists_for_open = false;
                ShowNotice(TranslateServerError(errMsg));
            }
            g_pending_action = false;
            return;
        }
        std::vector<int> m = IntVecFromArray(resp[@"merge"]);
        std::vector<int> l = IntVecFromArray(resp[@"level"]);
        std::vector<int> s = IntVecFromArray(resp[@"sell"]);
        bool hasAwaken = [resp[@"awaken"] isKindOfClass:[NSArray class]];
        std::vector<int> a = hasAwaken ? IntVecFromArray(resp[@"awaken"]) : std::vector<int>{};
        g_cache.lists[kMerge]  = m;
        g_cache.lists[kLevel]  = l;
        g_cache.lists[kSell]   = s;
        g_cache.lists[kAwaken] = a;
        bool hasSkill = [resp[@"skill"] isKindOfClass:[NSArray class]];
        g_cache.lists[kSkill]  = hasSkill ? IntVecFromArray(resp[@"skill"]) : std::vector<int>{};
        bool hasExtra = [resp[@"limit"] isKindOfClass:[NSArray class]] && [resp[@"lock"] isKindOfClass:[NSArray class]] && [resp[@"unlock"] isKindOfClass:[NSArray class]];
        g_cache.lists[kLimit]  = hasExtra ? IntVecFromArray(resp[@"limit"]) : std::vector<int>{};
        g_cache.lists[kLock]   = hasExtra ? IntVecFromArray(resp[@"lock"]) : std::vector<int>{};
        g_cache.lists[kUnlock] = hasExtra ? IntVecFromArray(resp[@"unlock"]) : std::vector<int>{};
        g_cache.keep = [resp[@"keep"] respondsToSelector:@selector(intValue)] ? [resp[@"keep"] intValue] : reqKeep;
        g_cache.ts = CFAbsoluteTimeGetCurrent();
        g_cache.box_count = reqSnap.count;
        g_cache.box_last_seq = reqSnap.last_seq;
        g_cache.from_apply_delta = false;
        g_cache.valid = true;
        g_cache.failed = false;
        SetAwakenSupported(hasAwaken);
        SetSkillSupported(hasSkill);
        SetExtraSupported(hasExtra);
        MuLog(@"MU_IOS lists arrived merge=%d level=%d awaken=%d sell=%d has_awaken=%d",
              (int)m.size(), (int)l.size(), (int)a.size(), (int)s.size(), hasAwaken ? 1 : 0);
        if (g_waiting_lists_for_open && g_list.view) {
            g_waiting_lists_for_open = false;
            ApplyListRowsToView(g_list.kind, g_cache.lists[g_list.kind]);
        }
        if (g_pending_action) {
            g_pending_action = false;
            if (g_list.view && !g_list.chosen.empty() && !g_busy && !g_reloading) {
                RequestActionConfirm();
            }
        }
    }];
}

// ---- Strict rate-limited network flow (fallback per-list + preview/apply) ----
static void FetchListAndShow(int kind, BOOL refresh) {
    if (g_busy || g_any_in_flight || g_reloading) return;
    double wait = WaitSecondsForPlayerRequest(CFAbsoluteTimeGetCurrent());
    if (wait > 0.0) {
        int myWaitGen = g_seq_gen;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (myWaitGen != g_seq_gen) return;
            FetchListAndShow(kind, refresh);
        });
        return;
    }
    g_busy = true;
    g_any_in_flight = true;
    int myGen = ++g_seq_gen;
    NSDictionary *vals = nil;
    if (kind == kMerge) {
        vals = MergeValues(@[], g_keep);
    } else if (kind == kLevel) {
        vals = @{};
    } else if (kind >= kAwaken) {
        vals = @{@"selected_units": @[]};
    } else if (kind == kSell) {
        vals = @{@"excluded": @[]};
    }
    NSString *route = RouteFor(kind, NO);
    if (!vals || !route) {
        g_any_in_flight = false;
        g_busy = false;
        return;
    }
    RecordRequestTime();
    MuLog(@"MU_IOS list requested kind=%d", kind);
    [ModInventoryHud postFullToolAction:route values:vals opId:nil timeout:90.0 completion:^(NSDictionary *resp, NSString *errMsg, BOOL isNet) {
        (void)isNet;
        g_any_in_flight = false;
        if (myGen != g_seq_gen) return;
        g_busy = false;
        if (errMsg || !resp) {
            MuLog(@"MU_IOS list arrived kind=%d rows=0 err=%@", kind, errMsg ?: @"no_resp");
            ShowNotice(TranslateServerError(errMsg));
            return;
        }
        NSArray *rows = [resp[(kind == kMerge) ? @"changes" : @"units"] isKindOfClass:[NSArray class]]
                      ? resp[(kind == kMerge) ? @"changes" : @"units"] : @[];
        MuLog(@"MU_IOS list arrived kind=%d rows=%lu", kind, (unsigned long)rows.count);
        bool alreadyOpen = (g_list.view != nullptr && g_list.kind == kind);
        if (!alreadyOpen && (refresh || !g_menu_view || IsTransitioning())) return;
        if (!alreadyOpen) OpenListView(kind);
        if (!g_list.view) return;
        g_list.units.clear();
        g_list.units.reserve(rows.count);
        for (id row in rows) {
            int s = SeqFromObj(row);
            if (s > 0) g_list.units.push_back(s);
        }
        g_list.chosen.clear();
        FillList();
        if (!alreadyOpen) {
            Function a{}, b{};
            Addr<void(*)(void*,bool,const Function*,const Function*)>(kFnPushTo)(g_list.view, true, &a, &b);
            MuLog(@"MU_IOS list pushed");
        }
    }];
}

static void RequestActionConfirm() {
    if (g_busy || g_keep_blocking || g_reloading || g_list.chosen.empty()) return;
    if (g_lists_in_flight || g_any_in_flight) {
        g_pending_action = true;
        return;
    }
    double wait = WaitSecondsForPlayerRequest(CFAbsoluteTimeGetCurrent());
    if (wait > 0.0) {
        int myWaitGen = g_seq_gen;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (myWaitGen != g_seq_gen) return;
            RequestActionConfirm();
        });
        return;
    }
    g_busy = true;
    g_any_in_flight = true;
    int kind = g_list.kind;
    int myGen = ++g_seq_gen;
    std::unordered_set<int> sentShown(g_list.units.begin(), g_list.units.end());
    std::unordered_set<int> sentChosen = g_list.chosen;
    NSMutableArray<NSNumber*> *yes = [NSMutableArray new];
    NSMutableArray<NSNumber*> *no = [NSMutableArray new];
    for (int seq : g_list.units) {
        [(g_list.chosen.count(seq) ? yes : no) addObject:@(seq)];
    }
    NSDictionary *vals = nil;
    if (kind == kMerge) {
        vals = MergeValues(no, g_keep);
    } else if (kind == kLevel || kind >= kAwaken) {
        vals = @{@"selected_units": yes};
    } else if (kind == kSell) {
        vals = @{@"excluded": no};
    }
    NSString *route = RouteFor(kind, NO);
    if (!vals || !route) {
        g_any_in_flight = false;
        g_busy = false;
        return;
    }
    RecordRequestTime();
    [ModInventoryHud postFullToolAction:route values:vals opId:nil timeout:90.0 completion:^(NSDictionary *resp, NSString *errMsg, BOOL isNet) {
        (void)isNet;
        g_any_in_flight = false;
        if (myGen != g_seq_gen) return;
        g_busy = false;
        if (errMsg || !resp) {
            ShowNotice(TranslateServerError(errMsg));
            return;
        }
        auto allInSet = [](id arrObj, const std::unordered_set<int> &allowed) -> bool {
            if (![arrObj isKindOfClass:[NSArray class]]) return false;
            for (id row in (NSArray *)arrObj) {
                if (![row isKindOfClass:[NSDictionary class]]) return false;
                id seqObj = row[@"folder_unit_no"];
                if (![seqObj respondsToSelector:@selector(intValue)]) return false;
                if (allowed.count([seqObj intValue]) == 0) return false;
            }
            return true;
        };
        auto checkPreviewOk = [&]() -> bool {
            if (kind == kMerge) {
                return allInSet(resp[@"changes"], sentChosen);
            }
            if (kind == kLevel || kind == kSkill || kind == kLimit) {
                return allInSet(resp[@"changes"], sentChosen);
            }
            if (kind == kLock || kind == kUnlock) {
                return allInSet(resp[@"changes"], sentChosen) && [resp[@"characters"] longLongValue] == (long long)sentChosen.size();
            }
            if (kind == kSell) {
                return allInSet(resp[@"units"], sentShown) &&
                       [resp[@"count"] respondsToSelector:@selector(longLongValue)] &&
                       [resp[@"count"] longLongValue] == (long long)sentChosen.size();
            }
            if (kind == kAwaken) {
                id unitsObj = resp[@"units"];
                id countObj = resp[@"count"];
                id lmObj = resp[@"lack_materials"];
                id lcObj = resp[@"lack_coins"];
                if (![unitsObj isKindOfClass:[NSArray class]] ||
                    ![countObj respondsToSelector:@selector(longLongValue)] ||
                    ![lmObj respondsToSelector:@selector(longLongValue)] ||
                    ![lcObj respondsToSelector:@selector(longLongValue)]) {
                    return false;
                }
                NSArray *arr = (NSArray *)unitsObj;
                long long cnt = [countObj longLongValue];
                long long lm = [lmObj longLongValue];
                long long lc = [lcObj longLongValue];
                if (cnt < 0 || lm < 0 || lc < 0) return false;
                if (cnt != (long long)arr.count) return false;
                if ((cnt + lm + lc) != (long long)sentChosen.size()) return false;
                std::unordered_set<int> seen;
                for (id row in arr) {
                    int s = SeqFromObj(row);
                    if (s <= 0 || sentChosen.count(s) == 0 || !seen.insert(s).second) return false;
                }
                return true;
            }
            return false;
        };
        auto handlePreviewMismatch = [&]() {
            MuLog(@"MU_IOS preview mismatch kind=%d -> refreshing list", kind);
            g_cache.valid = false;
            g_cache.failed = false;
            g_lists_gen++;
            ShowNotice(IsJa() ? @"キャラの所持状況が変わりました。\nもう一度リストを確認してください。"
                              : @"Your units have changed.\nPlease check the list again.");
            if (g_list.view) {
                if (g_lists_disabled) {
                    FetchListAndShow(kind, YES);
                } else {
                    g_waiting_lists_for_open = true;
                    RequestMassLists(false, false);
                }
            }
        };
        if (kind == kAwaken && !checkPreviewOk()) {
            handlePreviewMismatch();
            return;
        }
        NSString *refusal = RefusalText(kind, resp);
        if (refusal) {
            ShowNotice(refusal);
            return;
        }
        if (kind != kAwaken && !checkPreviewOk()) {
            handlePreviewMismatch();
            return;
        }
        NSMutableDictionary *applyVals = [vals mutableCopy];
        NSString *ph = [resp[@"plan_hash"] isKindOfClass:[NSString class]] ? resp[@"plan_hash"] : @"";
        applyVals[@"plan_hash"] = ph;
        g_confirm_kind = kind;
        g_confirm_values = applyVals;
        NSString *verb = [NSString stringWithUTF8String:ActionVerbCStr(kind)] ?: @"OK";
        ShowConfirm(QuestionText(kind, resp), verb);
    }];
}

// ---- Box reload (PlayerStatusKeeper) ----
static void OnReloadFinished(bool ok);
static void psk_ok(void*) {
    dispatch_async(dispatch_get_main_queue(), ^{ OnReloadFinished(true); });
}
static void psk_fail(void*, int) {
    dispatch_async(dispatch_get_main_queue(), ^{ OnReloadFinished(false); });
}
static void *g_psk_vt[] = {
    reinterpret_cast<void*>(&psk_ok),
    reinterpret_cast<void*>(&psk_fail),
    reinterpret_cast<void*>(&psk_ok),
    reinterpret_cast<void*>(&psk_ok),
};
static Callable g_psk_delegate = {g_psk_vt};

static bool RequestStatusReload(int type, bool loading = true) {
    static void *sKeeper = nullptr;
    void *next = Addr<void*(*)()>(kFnPskCreate)();
    if (!next) return false;
    Retain(next);
    if (sKeeper) {
        Field<void*>(sKeeper, kPskDelegate) = nullptr;
        Release(sKeeper);
    }
    sKeeper = next;
    Field<void*>(sKeeper, kPskDelegate) = &g_psk_delegate;
    Addr<void(*)(void*,int,bool)>(kFnPskGetStatus)(sKeeper, type, loading);
    return true;
}

static void StartFullReloadFallback(int kind, const char *reason, bool hasLists) {
    if (reason) MuLog(@"MU_IOS delta fallback reason=%s", reason);
    g_delta = DeltaState();
    g_delta_busy = false;
    g_items_refresh_only = false;
    g_cache.from_apply_delta = false;
    g_cache.valid = false;
    g_cache.failed = false;
    g_apply_lists_pending = hasLists;
    g_confirm_kind = kind;
    g_busy = true;
    g_reloading = true;
    g_reload_stage = kStatusUnits;
    g_reload_start_ts = CFAbsoluteTimeGetCurrent();
    uint64_t tok = ++g_reload_token;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (g_reload_stage != 0 && g_reload_token == tok) OnReloadFinished(false);
    });
    if (!RequestStatusReload(kStatusUnits, true)) OnReloadFinished(false);
}

static bool g_quick_again = false;
// After a change in Quick Tools, while its screen is still open: refresh behind it. The Mass Upgrade menu is below, where this is safe.
static void QuickToolsChanged(bool units, int coins, int ghosts) {
    if (coins >= 0) {
        Addr<void(*)(int)>(kFnSetBit)(coins);
        if (void *h = *Addr<void**>(kHeaderGlobal)) Addr<void(*)(void*)>(kFnHeaderUpdateBit)(h);
    }
    if (ghosts >= 0) *Addr<int32_t*>(kPuchiMedalsGlobal) = ghosts;
    if (g_reload_stage != 0) { g_quick_again = true; return; }  // changed again during a reload: once more when it is done
    g_lists_gen++;
    g_cache.valid = false;
    if (!units) {
        g_items_refresh_only = true;
        if (!RequestStatusReload(kStatusItems, false)) g_items_refresh_only = false;
        return;
    }
    StartFullReloadFallback(kQuick, "quick tools", false);
}

static void OnReloadFinished(bool ok) {
    if (g_items_refresh_only) {
        g_items_refresh_only = false;
        return;
    }
    if (g_reload_stage == 0) return;
    if (ok && g_reload_stage == kStatusUnits && g_confirm_kind != kMerge) {
        g_reload_stage = kStatusItems;
        if (!RequestStatusReload(kStatusItems, true)) OnReloadFinished(false);
        return;
    }
    g_reload_stage = 0;
    g_reload_token++;
    g_reloading = false;
    g_busy = false;
    double took = (g_reload_start_ts > 0.0) ? (CFAbsoluteTimeGetCurrent() - g_reload_start_ts) : 0.0;
    g_reload_start_ts = 0.0;
    MuLog(@"MU_IOS box reload took %.1fs", took);
    if (g_quick_again && g_confirm_kind == kQuick) {
        g_quick_again = false;
        QuickToolsChanged(true, -1, -1);
        return;
    }
    bool hadApplyLists = g_apply_lists_pending;
    g_apply_lists_pending = false;
    if (!ok) {
        g_cache.valid = false;
        g_cache.failed = false;
        g_cache.from_apply_delta = false;
        ShowNotice(IsJa() ? @"変更は保存されました。\nゲームを再起動して\nキャラ一覧を更新してください。"
                          : @"Your changes are saved.\nPlease restart the game to refresh your box.");
        return;
    }
    if (hadApplyLists) {
        BoxSnap snap = CurrentBoxSnap();
        g_cache.box_count = snap.count;
        g_cache.box_last_seq = snap.last_seq;
        g_cache.ts = CFAbsoluteTimeGetCurrent();
        g_cache.valid = true;
        g_cache.failed = false;
        if (g_list.view && g_list.kind == g_confirm_kind) {
            RedrawVisible();
        }
        return;
    }
    if (g_list.view && g_list.kind == g_confirm_kind) {
        if (g_lists_disabled) {
            FetchListAndShow(g_confirm_kind, YES);
        } else {
            g_waiting_lists_for_open = true;
            RequestMassLists(false, false);
        }
    }
}

static bool ParseBoxDelta(NSDictionary *deltaDict, int kind, DeltaState &out, const char *&errReason) {
    out = DeltaState();
    out.kind = kind;
    if (![deltaDict isKindOfClass:[NSDictionary class]]) { errReason = "missing box_delta"; return false; }
    id updObj = deltaDict[@"updated"];
    id remObj = deltaDict[@"removed"];
    if (![updObj isKindOfClass:[NSArray class]] || ![remObj isKindOfClass:[NSArray class]]) {
        errReason = "bad box_delta arrays";
        return false;
    }
    std::unordered_set<int> allRemoved;
    for (id v in (NSArray *)remObj) {
        int s = SeqFromObj(v);
        if (s <= 0) { errReason = "bad removed seq"; return false; }
        out.sold.push_back(s);
        allRemoved.insert(s);
    }
    for (id entryObj in (NSArray *)updObj) {
        if (![entryObj isKindOfClass:[NSDictionary class]]) { errReason = "bad updated entry"; return false; }
        NSDictionary *entry = (NSDictionary *)entryObj;
        if (entry[@"favorite"]) {
            DeltaUpdateItem one;
            one.seq = SeqFromObj(entry[@"seq"]);
            one.favorite = [entry[@"favorite"] boolValue] ? 1 : 0;
            if (one.seq <= 0) { errReason = "bad favorite seq"; return false; }
            out.updated.push_back(std::move(one));
            continue;
        }
        id repObj = entry[@"reply"];
        if (![repObj isKindOfClass:[NSDictionary class]]) { errReason = "missing entry reply"; return false; }
        NSDictionary *rep = (NSDictionary *)repObj;
        if (rep[@"bits"] == nil || rep[@"bits"] == [NSNull null] ||
            ![rep[@"effect"] isKindOfClass:[NSArray class]] ||
            ![rep[@"enhanced"] isKindOfClass:[NSDictionary class]] ||
            ![rep[@"gifts"] isKindOfClass:[NSArray class]]) {
            errReason = "reply missing required keys";
            return false;
        }
        NSDictionary *enh = (NSDictionary *)rep[@"enhanced"];
        int seq = SeqFromObj(entry[@"folder_unit_no"]);
        if (seq <= 0) seq = SeqFromObj(entry[@"seq"]);
        if (seq <= 0) seq = SeqFromObj(enh[@"folder_unit_no"]);
        if (seq <= 0) { errReason = "bad updated seq"; return false; }
        id btObj = enh[@"break_through_level"];
        int expBt = [btObj respondsToSelector:@selector(intValue)] ? [btObj intValue] : 0;
        NSError *serErr = nil;
        NSData *enhData = [NSJSONSerialization dataWithJSONObject:enh options:0 error:&serErr];
        if (!enhData || serErr || enhData.length == 0) {
            errReason = "enhanced serialize failed";
            return false;
        }
        DeltaUpdateItem it;
        it.seq = seq;
        it.exp_bt = expBt;
        id lvObj = enh[@"level"] ?: enh[@"lv"];
        id bugObj = enh[@"bug"] ?: enh[@"luck"];
        if ([lvObj respondsToSelector:@selector(intValue)]) it.exp_level = [lvObj intValue];
        if ([bugObj respondsToSelector:@selector(intValue)]) it.exp_bug = [bugObj intValue];
        it.enhanced_json.assign((const char *)enhData.bytes, enhData.length);
        if ([entry[@"bt"] isKindOfClass:[NSArray class]] && [(NSArray *)entry[@"bt"] count] == 6) {
            for (id v in (NSArray *)entry[@"bt"]) it.bt.push_back([v longLongValue]);
        }
        if (expBt > 0) {
            NSError *repErr = nil;
            NSData *repData = [NSJSONSerialization dataWithJSONObject:rep options:0 error:&repErr];
            if (!repData || repErr || repData.length == 0) {
                errReason = "reply serialize failed";
                return false;
            }
            it.reply_json.assign((const char *)repData.bytes, repData.length);
        }
        id mrem = entry[@"removed"];
        if ([mrem isKindOfClass:[NSArray class]]) {
            for (id mv in (NSArray *)mrem) {
                int ms = SeqFromObj(mv);
                if (ms <= 0) { errReason = "bad material seq"; return false; }
                it.removed.push_back(ms);
                allRemoved.insert(ms);
            }
        }
        out.updated.push_back(std::move(it));
    }
    out.box_before = CurrentBoxSnap().count;
    out.total_removed = allRemoved.size();
    out.total_units = out.sold.size() + out.updated.size();
    return true;
}

static bool ApplyOneSoldUnit(int seq) {
    void *unit = UnitBySeq(seq);
    if (!unit) return false;
    Retain(unit);
    Addr<void(*)(void*)>(kFnRemoveUnit)(unit);
    if (void *db = Addr<void*(*)()>(kFnGetUserDb)()) {
        Addr<void(*)(void*,int)>(kFnDeleteValuesFolder)(db, seq);
    }
    Release(unit);
    return true;
}

struct UnitTiming {
    bool slow = false;
    double build_ms = 0.0;
    double swap_ms = 0.0;
    double teams_ms = 0.0;
    double save_ms = 0.0;
    double luck_ms = 0.0;
    double materials_ms = 0.0;
};

static bool ApplyOneUpdatedUnitSlow(const DeltaUpdateItem &it, const char *&errReason, UnitTiming &t) {
    t.slow = true;
    double t0 = CFAbsoluteTimeGetCurrent();
    void *base = UnitBySeq(it.seq);
    if (!base) { errReason = "base unit not found"; return false; }
    void *keeper = Addr<void*(*)()>(kFnEnhKeeperCreate)();
    if (!keeper) { errReason = "keeper create failed"; return false; }
    Addr<void(*)(void*,void*)>(kFnEnhSetBase)(keeper, base);
    for (int mseq : it.removed) {
        void *mat = UnitBySeq(mseq);
        if (mat) Addr<void(*)(void*,void*)>(kFnEnhAddMaterial)(keeper, mat);
    }
    const char *parseErr = nullptr;
    void *j = Addr<void*(*)(const char*,const char**)>(kFnJsonParse)(it.reply_json.c_str(), &parseErr);
    if (!j || Field<int32_t>(j, 0x18) != 6) {
        if (j) Addr<void(*)(void*)>(kFnJsonDelete)(j);
        errReason = "json parse failed";
        return false;
    }
    alignas(16) uint8_t mapBuf[0x28] = {};
    *reinterpret_cast<float*>(mapBuf + 0x20) = 1.0f;
    Addr<void(*)(void*,void*)>(kFnJsonToValueMap)(j, mapBuf);
    Addr<void(*)(void*)>(kFnJsonDelete)(j);
    alignas(16) uint8_t replyBuf[0xc8] = {};
    *reinterpret_cast<void**>(replyBuf + 0xa8) = mapBuf;
    *reinterpret_cast<int32_t*>(replyBuf + 0xb0) = 10;
    Addr<void(*)(void*,void*)>(kFnEnhSuccess)(keeper, replyBuf);
    Addr<void(*)(void*)>(kFnDestroyValueMap)(mapBuf);
    t.build_ms = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0;
    void *after = UnitBySeq(it.seq);
    if (!after) { errReason = "updated unit missing after enhance"; return false; }
    if (it.exp_level >= 0 && Addr<int(*)(void*)>(kFnUnitGetLevel)(after) != it.exp_level) {
        errReason = "level mismatch";
        return false;
    }
    if (it.exp_bug >= 0 && Addr<int(*)(void*)>(kFnUnitGetBug)(after) != it.exp_bug) {
        errReason = "luck mismatch";
        return false;
    }
    return true;
}

static bool ApplyOneUpdatedUnit(const DeltaUpdateItem &it, const char *&errReason, UnitTiming &t) {
    // 1. Find old unit and check Break Through state before changing anything.
    void *oldUnit = UnitBySeq(it.seq);
    if (!oldUnit) { errReason = "base unit not found"; return false; }
    int oldBt = Addr<int(*)(void*)>(kFnUnitGetBtLevel)(oldUnit);
    int64_t oldBtHp = Addr<int64_t(*)(void*)>(kFnUnitGetBtHp)(oldUnit);
    int64_t oldBtAtk = Addr<int64_t(*)(void*)>(kFnUnitGetBtAtk)(oldUnit);
    int64_t oldBtHeal = Addr<int64_t(*)(void*)>(kFnUnitGetBtHeal)(oldUnit);
    if (it.favorite >= 0) {
        Addr<void(*)(void*,bool)>(kFnUnitSetFavorite)(oldUnit, it.favorite == 1);
        if (void *db = Addr<void*(*)()>(kFnGetUserDb)()) Addr<void(*)(void*,void*)>(kFnUnitSave)(oldUnit, db);
        return true;
    }
    int64_t newBtHp = oldBtHp, newBtAtk = oldBtAtk, newBtHeal = oldBtHeal;
    // Limit Break: bonuses before and after, from the same table the game uses.
    bool btKnown = it.bt.size() == 6 && it.bt[0] == oldBtHp && it.bt[1] == oldBtAtk && it.bt[2] == oldBtHeal;
    if (btKnown) { newBtHp = it.bt[3]; newBtAtk = it.bt[4]; newBtHeal = it.bt[5]; }
    if (it.bt.size() == 6 && !btKnown) { errReason = "bt bonus before differs"; return false; }
    const char *slowReason = nullptr;
    if (btKnown) {
        // nothing to look up
    } else if (oldBt != it.exp_bt) {
        slowReason = "bt level changed";
    } else if (it.exp_bt > 0 && oldBtHp == 0 && oldBtAtk == 0 && oldBtHeal == 0) {
        slowReason = "bt bonuses all zero on old unit";
    }
    if (slowReason) {
        if (it.reply_json.empty()) {
            errReason = "slow path missing reply_json";
            return false;
        }
        MuLog(@"MU_IOS unit seq=%d slow reason=%s oldBt=%d expBt=%d", it.seq, slowReason, oldBt, it.exp_bt);
        return ApplyOneUpdatedUnitSlow(it, errReason, t);
    }
    t.slow = false;
    double t0 = CFAbsoluteTimeGetCurrent();
    for (int mseq : it.removed) {
        if (!UnitBySeq(mseq)) { errReason = "material unit not found"; return false; }
    }
    // 2. Parse JSON of reply["enhanced"] ONLY into a 0x28 ValueMap.
    const char *parseErr = nullptr;
    void *j = Addr<void*(*)(const char*,const char**)>(kFnJsonParse)(it.enhanced_json.c_str(), &parseErr);
    if (!j || Field<int32_t>(j, 0x18) != 6) {
        if (j) Addr<void(*)(void*)>(kFnJsonDelete)(j);
        errReason = "enhanced json parse failed";
        return false;
    }
    alignas(16) uint8_t mapBuf[0x28] = {};
    *reinterpret_cast<float*>(mapBuf + 0x20) = 1.0f;
    Addr<void(*)(void*,void*)>(kFnJsonToValueMap)(j, mapBuf);
    Addr<void(*)(void*)>(kFnJsonDelete)(j);
    // 3. Build fresh UnitModel from ValueMap (matches box loader at 0x101093f8c).
    void *holder = Addr<void*(*)()>(kFnFriendshipHolder)();
    void *fresh = Addr<void*(*)(void*,void*,const char*,int,int)>(kFnUnitCreateFromMap)(holder, mapBuf, nullptr, 1, 0);
    if (!fresh) {
        Addr<void(*)(void*)>(kFnDestroyValueMap)(mapBuf);
        errReason = "createFromValueMap failed";
        return false;
    }
    // 4. Copy seq, favorite, costume, Break Through bonuses (if exp_bt > 0), and update bug ability while mapBuf is still alive.
    Addr<void(*)(void*,int)>(kFnUnitSetSeq)(fresh, it.seq);
    bool fav = Addr<bool(*)(void*)>(kFnUnitIsFavorite)(oldUnit);
    Addr<void(*)(void*,bool)>(kFnUnitSetFavorite)(fresh, fav);
    int64_t costume = Addr<int64_t(*)(void*)>(kFnUnitGetCostumeId)(oldUnit);
    Addr<void(*)(void*,int64_t)>(kFnUnitSetCostumeId)(fresh, costume);
    if (it.exp_bt > 0) {
        Addr<void(*)(void*,int64_t)>(kFnUnitSetBtHp)(fresh, newBtHp);
        Addr<void(*)(void*,int64_t)>(kFnUnitSetBtAtk)(fresh, newBtAtk);
        Addr<void(*)(void*,int64_t)>(kFnUnitSetBtHeal)(fresh, newBtHeal);
    }
    Addr<void(*)(void*,int)>(kFnUnitUpdateBugAbil)(fresh, 1);
    Addr<void(*)(void*)>(kFnDestroyValueMap)(mapBuf);
    double t1 = CFAbsoluteTimeGetCurrent();
    t.build_ms = (t1 - t0) * 1000.0;
    // 5. Verify level, Luck, Break Through level, and Break Through bonuses BEFORE swapping.
    int newLevel = Addr<int(*)(void*)>(kFnUnitGetLevel)(fresh);
    int newLuck = Addr<int(*)(void*)>(kFnUnitGetBug)(fresh);
    if (it.exp_level >= 0 && newLevel != it.exp_level) {
        errReason = "level mismatch";
        return false;
    }
    if (it.exp_bug >= 0 && newLuck != it.exp_bug) {
        errReason = "luck mismatch";
        return false;
    }
    if (Addr<int(*)(void*)>(kFnUnitGetBtLevel)(fresh) != it.exp_bt) {
        errReason = "bt level mismatch";
        return false;
    }
    if (Addr<int64_t(*)(void*)>(kFnUnitGetBtHp)(fresh) != newBtHp ||
        Addr<int64_t(*)(void*)>(kFnUnitGetBtAtk)(fresh) != newBtAtk ||
        Addr<int64_t(*)(void*)>(kFnUnitGetBtHeal)(fresh) != newBtHeal) {
        errReason = "bt bonus mismatch";
        return false;
    }
    // 6. Replace unit in box.
    Retain(oldUnit);
    int oldLuck = Addr<int(*)(void*)>(kFnUnitGetBug)(oldUnit);
    Addr<void(*)(void*,void*)>(kFnReplaceUnit)(oldUnit, fresh);
    double t2 = CFAbsoluteTimeGetCurrent();
    t.swap_ms = (t2 - t1) * 1000.0;
    // 7. Update EVERY non-null team in all four team vectors (call 0x101304de0 once).
    const uintptr_t vecFns[4] = { kFnTeamsVec1, kFnTeamsVec2, kFnTeamsVec3, kFnTeamsVec4 };
    auto updateMember = Addr<void(*)(void*,void*)>(kFnTeamUpdateMember);
    for (uintptr_t vfn : vecFns) {
        AtVec<void*> *teams = Addr<AtVec<void*>*(*)()>(vfn)();
        if (!teams || !teams->begin || teams->end < teams->begin) continue;
        for (void **tp = teams->begin; tp != teams->end; ++tp) {
            if (*tp) updateMember(*tp, fresh);
        }
    }
    double t3 = CFAbsoluteTimeGetCurrent();
    t.teams_ms = (t3 - t2) * 1000.0;
    // 8. Save updated unit to SQLite.
    if (void *db = Addr<void*(*)()>(kFnGetUserDb)()) {
        Addr<void(*)(void*,void*)>(kFnUnitSave)(fresh, db);
    }
    double t4 = CFAbsoluteTimeGetCurrent();
    t.save_ms = (t4 - t3) * 1000.0;
    // 9. Record obtained unit / friendship combo only when Luck changed.
    if (newLuck != oldLuck) {
        int baseId = (int)UnitBase(fresh);
        Addr<void(*)(int,int)>(kFnInsertObtainedUnit)(baseId, newLuck);
        std::unordered_map<int, int> acqMap;
        acqMap.emplace(baseId, newLuck);
        void *firstNode = *reinterpret_cast<void**>(reinterpret_cast<char*>(&acqMap) + 0x10);
        size_t nodeCount = *reinterpret_cast<size_t*>(reinterpret_cast<char*>(&acqMap) + 0x18);
        Addr<void(*)(void*,void*,size_t)>(kFnAddAcqCharacter)(holder, firstNode, nodeCount);
    }
    double t5 = CFAbsoluteTimeGetCurrent();
    t.luck_ms = (t5 - t4) * 1000.0;
    // 10. Remove merge materials using the existing sold-unit helper.
    for (int mseq : it.removed) {
        if (!ApplyOneSoldUnit(mseq)) {
            Release(oldUnit);
            errReason = "material remove failed";
            return false;
        }
    }
    // 11. Release oldUnit.
    Release(oldUnit);
    double t6 = CFAbsoluteTimeGetCurrent();
    t.materials_ms = (t6 - t5) * 1000.0;
    return true;
}

static void StepDeltaQueue() {
    if (!g_delta_busy) return;
    double frameStart = CFAbsoluteTimeGetCurrent();
    while (g_delta.sold_idx < g_delta.sold.size() || g_delta.upd_idx < g_delta.updated.size()) {
        double uStart = CFAbsoluteTimeGetCurrent();
        if (g_delta.sold_idx < g_delta.sold.size()) {
            int seq = g_delta.sold[g_delta.sold_idx++];
            if (!ApplyOneSoldUnit(seq)) {
                StartFullReloadFallback(g_delta.kind, "sold unit not found", true);
                return;
            }
        } else {
            const DeltaUpdateItem &it = g_delta.updated[g_delta.upd_idx++];
            const char *err = "enhance failed";
            UnitTiming timing{};
            if (!ApplyOneUpdatedUnit(it, err, timing)) {
                StartFullReloadFallback(g_delta.kind, err, true);
                return;
            }
            if (g_delta.unit_logs < 10) {
                g_delta.unit_logs++;
                MuLog(@"MU_IOS unit seq=%d path=%s bt=%d build=%.0fms swap=%.0fms teams=%.0fms save=%.0fms luck=%.0fms materials=%.0fms",
                      it.seq, timing.slow ? "slow" : "fast", it.exp_bt,
                      timing.build_ms, timing.swap_ms, timing.teams_ms,
                      timing.save_ms, timing.luck_ms, timing.materials_ms);
            }
        }
        g_delta.done_units++;
        double uMs = (CFAbsoluteTimeGetCurrent() - uStart) * 1000.0;
        if (uMs > g_delta.slowest_ms) g_delta.slowest_ms = uMs;
        if ((CFAbsoluteTimeGetCurrent() - frameStart) >= 0.006) break;
    }
    if (g_delta.sold_idx < g_delta.sold.size() || g_delta.upd_idx < g_delta.updated.size()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.016 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            StepDeltaQueue();
        });
        return;
    }
    BoxSnap endSnap = CurrentBoxSnap();
    if (g_delta.box_before < g_delta.total_removed || endSnap.count != g_delta.box_before - g_delta.total_removed) {
        MuLog(@"MU_IOS delta count mismatch before=%zu removed=%zu after=%zu", g_delta.box_before, g_delta.total_removed, endSnap.count);
        StartFullReloadFallback(g_delta.kind, "box count mismatch", true);
        return;
    }
    double took = CFAbsoluteTimeGetCurrent() - g_delta.start_ts;
    size_t done = g_delta.done_units;
    double slow = g_delta.slowest_ms;
    size_t before = g_delta.box_before;
    int kind = g_delta.kind;
    g_delta = DeltaState();
    g_delta_busy = false;
    g_cache.box_count = endSnap.count;
    g_cache.box_last_seq = endSnap.last_seq;
    g_cache.ts = CFAbsoluteTimeGetCurrent();
    g_cache.from_apply_delta = false;
    g_cache.valid = true;
    g_cache.failed = false;
    MuLog(@"MU_IOS delta done units=%zu took=%.1fs slowest=%.0fms box=%zu->%zu", done, took, slow, before, endSnap.count);
    RedrawVisible();
    if (kind != kMerge && kind != kLock && kind != kUnlock) {
        g_items_refresh_only = true;
        if (!RequestStatusReload(kStatusItems, false)) g_items_refresh_only = false;
    }
}

static void ExecuteApply(NSString *route, NSDictionary *vals, NSString *opId, int kind, BOOL didRetry) {
    g_any_in_flight = true;
    RecordRequestTime();
    [ModInventoryHud postFullToolAction:route values:vals opId:opId timeout:90.0 completion:^(NSDictionary *resp, NSString *errMsg, BOOL isNet) {
        g_any_in_flight = false;
        if (isNet && !didRetry) {
            MuLog(@"MU_IOS retrying %@ with same opId=%@", route, opId);
            ExecuteApply(route, vals, opId, kind, YES);
            return;
        }
        if (errMsg || !resp) {
            g_busy = false;
            ShowNotice(TranslateServerError(errMsg));
            return;
        }
        // Clear cached lists immediately and invalidate any older in-flight mass_lists response.
        g_cache.valid = false;
        g_cache.failed = false;
        g_cache.from_apply_delta = false;
        g_lists_gen++;
        g_waiting_lists_for_open = false;
        g_pending_action = false;
        g_keep_blocking = false;
        g_apply_lists_pending = false;
        if ([resp[@"coins_after"] isKindOfClass:[NSNumber class]]) {
            Addr<void(*)(int)>(kFnSetBit)([resp[@"coins_after"] intValue]);
            if (void *h = *Addr<void**>(kHeaderGlobal)) {
                Addr<void(*)(void*)>(kFnHeaderUpdateBit)(h);
            }
        }
        if ([resp[@"ghosts_after"] isKindOfClass:[NSNumber class]]) {
            *Addr<int32_t*>(kPuchiMedalsGlobal) = [resp[@"ghosts_after"] intValue];
        }
        id listsObj = resp[@"lists"];
        bool hasLists = false;
        if ([listsObj isKindOfClass:[NSDictionary class]]) {
            NSDictionary *ld = (NSDictionary *)listsObj;
            if ([ld[@"keep"] respondsToSelector:@selector(intValue)] &&
                [ld[@"merge"] isKindOfClass:[NSArray class]] &&
                [ld[@"level"] isKindOfClass:[NSArray class]] &&
                [ld[@"sell"] isKindOfClass:[NSArray class]]) {
                bool hasAwaken = [ld[@"awaken"] isKindOfClass:[NSArray class]];
                g_cache.lists[kMerge]  = IntVecFromArray(ld[@"merge"]);
                g_cache.lists[kLevel]  = IntVecFromArray(ld[@"level"]);
                g_cache.lists[kSell]   = IntVecFromArray(ld[@"sell"]);
                g_cache.lists[kAwaken] = hasAwaken ? IntVecFromArray(ld[@"awaken"]) : std::vector<int>{};
                bool hasSkill = [ld[@"skill"] isKindOfClass:[NSArray class]];
                g_cache.lists[kSkill]  = hasSkill ? IntVecFromArray(ld[@"skill"]) : std::vector<int>{};
                bool hasExtra = [ld[@"limit"] isKindOfClass:[NSArray class]] && [ld[@"lock"] isKindOfClass:[NSArray class]] && [ld[@"unlock"] isKindOfClass:[NSArray class]];
                g_cache.lists[kLimit]  = hasExtra ? IntVecFromArray(ld[@"limit"]) : std::vector<int>{};
                g_cache.lists[kLock]   = hasExtra ? IntVecFromArray(ld[@"lock"]) : std::vector<int>{};
                g_cache.lists[kUnlock] = hasExtra ? IntVecFromArray(ld[@"unlock"]) : std::vector<int>{};
                g_cache.keep = [ld[@"keep"] intValue];
                g_cache.valid = false;
                g_cache.failed = false;
                SetAwakenSupported(hasAwaken);
                SetSkillSupported(hasSkill);
                SetExtraSupported(hasExtra);
                hasLists = true;
                if (g_list.view && g_list.kind == kind) {
                    g_list.units = g_cache.lists[kind];
                    g_list.chosen.clear();
                    FillList();
                    if (g_list.grid) Addr<void(*)(void*,float)>(kFnGridUpdate)(g_list.grid, 0.0f);
                    MuLog(@"MU_IOS list updated from apply kind=%d count=%d", kind, (int)g_list.units.size());
                }
            }
        }
        NSString *done = @"";
        if (IsJa()) {
            if (kind == kMerge) {
                done = [NSString stringWithFormat:@"重複キャラ %@体を\n%@体のキャラに合成しました！",
                        FmtNum([resp[@"consumed"] longLongValue]),
                        FmtNum([resp[@"characters"] longLongValue])];
            } else if (kind == kLevel) {
                done = [NSString stringWithFormat:@"%@体のキャラが\nレベルアップしました！",
                        FmtNum([resp[@"characters"] longLongValue])];
            } else if (kind == kAwaken) {
                done = [NSString stringWithFormat:@"%@体のキャラを覚醒しました！",
                        FmtNum([resp[@"count"] longLongValue])];
            } else if (kind == kSkill) {
                done = [NSString stringWithFormat:@"%@体のキャラの\nワザを強化しました！",
                        FmtNum([resp[@"characters"] longLongValue])];
            } else if (kind == kLimit) {
                done = [NSString stringWithFormat:@"%@体のキャラを限界突破しました！",
                        FmtNum([resp[@"characters"] longLongValue])];
                if ([resp[@"panels"] longLongValue] > 0) done = [done stringByAppendingFormat:@"\n開放したパネル：%@枚", FmtNum([resp[@"panels"] longLongValue])];
            } else if (kind == kLock || kind == kUnlock) {
                done = [NSString stringWithFormat:(kind == kLock ? @"%@体のキャラを\nお気に入りに登録しました！" : @"%@体のキャラの\nお気に入りを解除しました！"),
                        FmtNum([resp[@"characters"] longLongValue])];
            } else if (kind == kSell) {
                done = [NSString stringWithFormat:@"%@体のキャラを売却しました！",
                        FmtNum([resp[@"count"] longLongValue])];
            }
        } else {
            if (kind == kMerge) {
                done = [NSString stringWithFormat:@"Merged %@ into %@!",
                        FmtCount([resp[@"consumed"] longLongValue], @"dupe", @"dupes"),
                        FmtCount([resp[@"characters"] longLongValue], @"character", @"characters")];
            } else if (kind == kLevel) {
                done = [NSString stringWithFormat:@"Leveled up %@!",
                        FmtCount([resp[@"characters"] longLongValue], @"character", @"characters")];
            } else if (kind == kAwaken) {
                done = [NSString stringWithFormat:@"Awakened %@!",
                        FmtCount([resp[@"count"] longLongValue], @"character", @"characters")];
            } else if (kind == kSkill) {
                done = [NSString stringWithFormat:@"Raised the skills of\n%@!",
                        FmtCount([resp[@"characters"] longLongValue], @"character", @"characters")];
            } else if (kind == kLimit) {
                done = [NSString stringWithFormat:@"Upgraded %@!",
                        FmtCount([resp[@"characters"] longLongValue], @"character", @"characters")];
                if ([resp[@"panels"] longLongValue] > 0) done = [done stringByAppendingFormat:@"\nPanels opened: %@", FmtNum([resp[@"panels"] longLongValue])];
            } else if (kind == kLock || kind == kUnlock) {
                done = [NSString stringWithFormat:(kind == kLock ? @"Added %@\nto Favorites!" : @"Removed %@\nfrom Favorites!"),
                        FmtCount([resp[@"characters"] longLongValue], @"character", @"characters")];
            } else if (kind == kSell) {
                done = [NSString stringWithFormat:@"Sold %@!",
                        FmtCount([resp[@"count"] longLongValue], @"extra copy", @"extra copies")];
            }
        }
        ShowNotice(done);

        DeltaState parsed;
        const char *deltaErr = "missing box_delta";
        if (hasLists && ParseBoxDelta(resp[kind >= kLimit ? @"box_delta2" : @"box_delta"], kind, parsed, deltaErr)) {
            g_busy = false;
            g_cache.from_apply_delta = true;
            g_delta = std::move(parsed);
            g_delta.start_ts = CFAbsoluteTimeGetCurrent();
            g_delta_busy = true;
            MuLog(@"MU_IOS delta start updated=%d removed=%d", (int)g_delta.updated.size(), (int)g_delta.sold.size());
            double delay = g_delta.updated.empty() ? 0.15 : 0.5;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                StepDeltaQueue();
            });
            return;
        }
        if (hasLists) {
            StartFullReloadFallback(kind, deltaErr, true);
        } else {
            StartFullReloadFallback(kind, "missing lists", false);
        }
    }];
}

static void StartApplyConfirmed() {
    if (g_busy || g_any_in_flight || g_reloading || !g_confirm_values) return;
    if (g_delta_busy) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            StartApplyConfirmed();
        });
        return;
    }
    double wait = WaitSecondsForPlayerRequest(CFAbsoluteTimeGetCurrent());
    if (wait > 0.0) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            StartApplyConfirmed();
        });
        return;
    }
    g_busy = true;
    int kind = g_confirm_kind;
    NSDictionary *vals = g_confirm_values;
    g_confirm_values = nil;
    ExecuteApply(RouteFor(kind, YES), vals, NewOpId32(), kind, NO);
}

// ---- Touch & lifecycle hooks ----
static bool OverButtons(void *touch) {
    if (!touch) return false;
    return TouchGetLocation(touch).y < g_bar_top;
}

static void TapUnit(int index) {
    if (index < 0 || index >= (int)g_list.units.size() || g_reloading || g_busy || g_keep_blocking) return;
    int seq = g_list.units[index];
    if (!g_list.chosen.erase(seq)) {
        if (g_list.kind == kLevel && g_list.chosen.size() >= kLevelLimit) return;
        if (g_list.kind == kAwaken && g_list.chosen.size() >= kAwakenLimit) return;
        if (g_list.kind == kSkill && g_list.chosen.size() >= kSkillLimit) return;
        if (g_list.kind >= kLimit && g_list.chosen.size() >= SelectionLimitFor(g_list.kind, g_list.units.size())) return;
        g_list.chosen.insert(seq);
    }
    if (g_list.grid) {
        void **beg = Field<void**>(g_list.grid, kGridEntriesBegin);
        void **end = Field<void**>(g_list.grid, kGridEntriesEnd);
        if (beg && index < (int)(end - beg) && beg[index] && Field<uint8_t>(beg[index], kEntryVisible)) {
            if (void *c = Field<void*>(beg[index], kEntryCell)) DrawIcon(c, index);
        }
    }
    RefreshButtons();
}

static void TapButton(const std::string &name) {
    if (g_reloading || g_busy || g_keep_blocking) return;
    if (name == "muAll") {
        size_t limit = SelectionLimitFor(g_list.kind, g_list.units.size());
        bool clear = !g_list.chosen.empty() && g_list.chosen.size() >= limit;
        g_list.chosen.clear();
        if (!clear) {
            for (int seq : g_list.units) {
                if (g_list.chosen.size() >= limit) break;
                g_list.chosen.insert(seq);
            }
        }
        RedrawVisible();
        RefreshButtons();
    } else if (name == "muKeep") {
        g_keep = (g_keep % 3) + 1;
        g_cache.valid = false;
        g_cache.from_apply_delta = false;
        g_lists_gen++;
        RefreshButtons();
        if (g_lists_disabled) {
            FetchListAndShow(g_list.kind, YES);
        } else {
            g_waiting_lists_for_open = true;
            RequestMassLists(false, true);
        }
    } else if (name == "muGo" && !g_list.chosen.empty()) {
        RequestActionConfirm();
    }
}

static void hook_ugmv_touch_ended(void *listener, void *touch, void *node) {
    void *view = static_cast<uint8_t*>(listener) - kUgmvListener;
    if (view == g_list.view) {
        if (g_long_pressed) { g_long_pressed = false; return; }
        if (!IsTransitioning() && !g_reloading && NameOf(node) == "img_dummybadge_00" && !OverButtons(touch)) {
            TapUnit(ButtonIndex(node));
        }
        return;
    }
    if (NameOf(node) == "bt_com_base_000") {
        int idx = ButtonIndex(node);
        if (view == g_menu_view) {
            int kind = MenuKindAtRow(idx);
            if (kind == kQuick) {
                if (!IsTransitioning() && !g_reloading && !g_busy && !g_delta_busy) OpenQuickTools();
                return;
            }
            if (kind >= 0 && !IsTransitioning() && !g_reloading && !g_busy) {
                double now = CFAbsoluteTimeGetCurrent();
                if (!g_lists_disabled && CacheFreshForKeep(now)) {
                    double age = now - g_cache.ts;
                    OpenListView(kind);
                    if (!g_list.view) return;
                    ApplyListRowsToView(kind, g_cache.lists[kind]);
                    Function a{}, b{};
                    Addr<void(*)(void*,bool,const Function*,const Function*)>(kFnPushTo)(g_list.view, true, &a, &b);
                    MuLog(@"MU_IOS list opened from cache kind=%d age=%.1fs", kind, age);
                } else {
                    OpenListView(kind);
                    if (!g_list.view) return;
                    ShowPart(g_list.root, "S_BAR", false);
                    ShowPart(g_list.root, "not", false);
                    RefreshButtons();
                    Function a{}, b{};
                    Addr<void(*)(void*,bool,const Function*,const Function*)>(kFnPushTo)(g_list.view, true, &a, &b);
                    MuLog(@"MU_IOS list pushed");
                    if (g_lists_disabled) {
                        FetchListAndShow(kind, YES);
                    } else if (g_lists_in_flight) {
                        g_waiting_lists_for_open = true;
                    } else {
                        g_waiting_lists_for_open = true;
                        RequestMassLists(false, false);
                    }
                }
            }
            return;
        }
        if (idx == kRow) {
            if (!IsTransitioning() && !Addr<bool(*)()>(kFnTutorialOnTouch)()) {
                OpenMenu(view);
            }
            return;
        }
    }
    if (view != g_menu_view) orig_ugmv_touch_ended(listener, touch, node);
}

static void hook_ugmv_touch_pressed(void *listener, void *touch, void *node) {
    void *view = static_cast<uint8_t*>(listener) - kUgmvListener;
    if (view != g_list.view) { orig_ugmv_touch_pressed(listener, touch, node); return; }
    if (g_reloading || g_busy || IsTransitioning() || OverButtons(touch) || NameOf(node) != "img_dummybadge_00") return;
    int idx = ButtonIndex(node);
    void *unit = (idx >= 0 && idx < (int)g_list.units.size()) ? UnitBySeq(g_list.units[idx]) : nullptr;
    if (!unit) return;
    uint32_t param[4] = {};
    reinterpret_cast<uint8_t*>(param)[4] = 1;
    reinterpret_cast<uint8_t*>(param)[5] = 1;
    Addr<void*(*)()>(kFnPlayerGetInstance)();
    void *detail = Addr<void*(*)(void*,const void*)>(kFnUnitDetailCreate)(unit, param);
    if (!detail) return;
    Function a{}, b{};
    g_long_pressed = g_detail_seen = true;
    Addr<void(*)(void*,bool,const Function*,const Function*)>(kFnPushTo)(detail, true, &a, &b);
}

static void hook_ugmv_delegate_touch(void *delegate, void *touch, void *node) {
    if (static_cast<uint8_t*>(delegate) - kUgmvDelegate == g_list.view) {
        if (g_reloading) return;
        std::string nm = NameOf(node);
        if (nm.compare(0, 2, "mu") == 0) {
            if (!IsTransitioning()) TapButton(nm);
            return;
        }
    }
    orig_ugmv_delegate_touch(delegate, touch, node);
}

static void hook_ugmv_on_enter(void *view) {
    orig_ugmv_on_enter(view);
    if (!view || (view != g_menu_view && view != g_list.view)) return;
    bool isList = (view == g_list.view);
    g_long_pressed = false;
    if (g_detail_seen) {
        g_detail_seen = false;
        // Do not refetch or reset g_list.units / g_list.chosen on return from UnitDetailView;
        // the action preview re-checks favourites, matching Android.
    }
    if (!isList) {
        RebuildMenuRows();
    }
    if (!isList && !g_lists_disabled && !g_lists_in_flight && !g_any_in_flight && !g_reloading) {
        double now = CFAbsoluteTimeGetCurrent();
        if (!CacheFreshForKeep(now)) {
            RequestMassLists(true, false);
        }
    }
    std::string cap(isList ? KindRow(g_list.kind).title : EntryRow().title);
    std::string tip(isList ? KindTip(g_list.kind) : MenuTip());
    if (void *h = *Addr<void**>(kHeaderGlobal)) Addr<void(*)(void*,const std::string&)>(kFnHeaderSetCaption)(h, cap);
    if (void *f = *Addr<void**>(kFooterGlobal)) Addr<void(*)(void*,const std::string&)>(kFnFooterSetTips)(f, tip);
}

static void hook_ugmv_update(void *view, float dt) {
    orig_ugmv_update(view, dt);
    if (view == g_list.view && g_list.grid) Addr<void(*)(void*,float)>(kFnGridUpdate)(g_list.grid, dt);
}

static void hook_ugmv_destroy(void *view) {
    if (view == g_list.view) {
        if (g_list.grid) VCall<void(*)(void*)>(g_list.grid, 0x08)(g_list.grid);
        g_list = ListState();
        g_confirm_values = nil;
        g_waiting_lists_for_open = false;
        g_pending_action = false;
        g_keep_blocking = false;
    }
    if (view == g_menu_view) {
        g_menu_view = nullptr;
        g_menu_list = nullptr;
        g_menu_built_count = 0;
    }
    orig_ugmv_destroy(view);
}

// ---- Vtable / BSS slot swapper with logging & chaining ----
template <typename F>
static bool SwapSlot(const char *name, void **slot, uintptr_t expectedUnslid, F &origOut, F replacement) {
    void *found = *slot;
    void *expected = expectedUnslid ? Addr<void*>(expectedUnslid) : nullptr;
    void *ours = reinterpret_cast<void*>(replacement);
    if (found == ours) {
        MuLog(@"MU_SLOT %s: already installed (%p)", name, found);
        return true;
    }
    if (expected && found != expected) {
        MuLog(@"MU_SLOT %s: found=%p expected=%p -> chaining", name, found, expected);
        origOut = found ? reinterpret_cast<F>(found) : reinterpret_cast<F>(expected);
    } else {
        origOut = expected ? reinterpret_cast<F>(expected) : nullptr;
        MuLog(@"MU_SLOT %s: found=%p expected=%p -> ok", name, found, expected);
    }
    *slot = ours;
    return (*slot == ours);
}

static bool CheckBlTarget(const char *name, uintptr_t siteUnslid, uintptr_t expectedCaveUnslid) {
    uint32_t insn = *Addr<uint32_t*>(siteUnslid);
    if ((insn & 0xfc000000) != 0x94000000) {
        MuLog(@"MU_IOS skipped: %s @ 0x%lx is not BL (insn=0x%08x)", name, (unsigned long)siteUnslid, insn);
        return false;
    }
    uintptr_t target = siteUnslid + (uintptr_t)((((int32_t)(insn << 6)) >> 6) * 4);
    if (target != expectedCaveUnslid) {
        MuLog(@"MU_IOS skipped: %s BL target=0x%lx != 0x%lx", name, (unsigned long)target, (unsigned long)expectedCaveUnslid);
        return false;
    }
    return true;
}

static void InstallMassUpgradeHooks() {
    if (g_ready) return;
    // Verify ALL 5 __TEXT trampoline call sites were installed by build_ios_ipa.py; install NOTHING if any differs.
    if (!CheckBlTarget("GSV_initNode",     0x100a26f04, 0x102340940) ||
        !CheckBlTarget("UGMV_setupData",   0x100deeba4, 0x102340954) ||
        !CheckBlTarget("UGMV_activeRoot1", 0x100deebc4, 0x102340968) ||
        !CheckBlTarget("UGMV_activeRoot",  0x100deefa4, 0x102340968) ||
        !CheckBlTarget("UGMV_createList",  0x100def074, 0x10234097c)) {
        return;
    }
    bool badge = SwapSlot("gsv_initNode", Addr<void**>(kHookSlotGsvInitNode), 0, orig_gsv_init_node, &hook_gsv_init_node);
    if (!orig_gsv_init_node) orig_gsv_init_node = Addr<decltype(orig_gsv_init_node)>(kExpGsvInitNode);

    void **ugVt  = Addr<void**>(kUgmvVt);
    void **miVt  = Addr<void**>(kUgmvMiVt);
    void **lisVt = Addr<void**>(kUgmvListenerVt);

    // Hook row creation (createList) LAST so row 5 never appears without all its handlers!
    bool rows =
        SwapSlot("touchEnded",    &lisVt[4],  kExpListenerTouchEnded, orig_ugmv_touch_ended,   &hook_ugmv_touch_ended) &&
        SwapSlot("touchPressed",  &lisVt[6],  kExpListenerTouchPress, orig_ugmv_touch_pressed, &hook_ugmv_touch_pressed) &&
        SwapSlot("delegateTouch", &miVt[5],   kExpUgmvDelegateTouch,  orig_ugmv_delegate_touch,&hook_ugmv_delegate_touch) &&
        SwapSlot("onEnter",       &ugVt[100], kExpUgmvOnEnter,        orig_ugmv_on_enter,      &hook_ugmv_on_enter) &&
        SwapSlot("update",        &ugVt[123], kExpUgmvUpdate,         orig_ugmv_update,        &hook_ugmv_update) &&
        SwapSlot("destroy",       &ugVt[1],   kExpUgmvDestroy,        orig_ugmv_destroy,       &hook_ugmv_destroy) &&
        SwapSlot("setupData",     Addr<void**>(kHookSlotUgmvSetupData), 0, orig_ugmv_setup_data, &hook_ugmv_setup_data) &&
        SwapSlot("activeRoot",    Addr<void**>(kHookSlotUgmvActiveRt),  0, orig_ugmv_active_root, &hook_ugmv_active_root);
    if (!orig_ugmv_setup_data)  orig_ugmv_setup_data  = Addr<decltype(orig_ugmv_setup_data)>(kExpUgmvSetupData);
    if (!orig_ugmv_active_root) orig_ugmv_active_root = Addr<decltype(orig_ugmv_active_root)>(kExpUgmvActiveRoot);
    if (rows) {
        rows = SwapSlot("createList", Addr<void**>(kHookSlotUgmvCreateLst), 0, orig_ugmv_create_list, &hook_ugmv_create_list);
        if (!orig_ugmv_create_list) orig_ugmv_create_list = Addr<decltype(orig_ugmv_create_list)>(kExpUgmvCreateList);
    }
    g_ready = badge && rows;
    MuLog(@"MU_IOS installed: owned_badge=%d mass_upgrade=%d", badge ? 1 : 0, rows ? 1 : 0);
}

} // namespace mu_ios

// ---- Quick Tools -------------------------------------------------------------------------------------------------
// The server sends every page (private_quick_tools.py); this screen only draws it, like QuickToolsDialog.java.

static UIColor *QtColor(uint32_t rgb) {
    return [UIColor colorWithRed:((rgb >> 16) & 255) / 255.0 green:((rgb >> 8) & 255) / 255.0 blue:(rgb & 255) / 255.0 alpha:1.0];
}
static NSString *QtText(NSDictionary *d, NSString *key) {
    return [d[key] isKindOfClass:[NSString class]] ? d[key] : @"";
}
static NSArray *QtList(NSDictionary *d, NSString *key) {
    return [d[key] isKindOfClass:[NSArray class]] ? d[key] : @[];
}


// Pictures: parts of the game's own interface from the app, units, items and banners from the CDN (kept in the caches folder).
static NSString *const kQtCdn = @"https://" CFG_DOMAIN "/cdn/assets/";
static NSCache<NSString *, UIImage *> *QtCache(void) {
    static NSCache *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        cache = [NSCache new];
        cache.totalCostLimit = 20 << 20;
    });
    return cache;
}
static UIImage *QtDecode(NSData *raw) {  // the game mixes the first 0x500 bytes of its pictures with one of these
    static const char *const kKeys[] = {CFG_IMG_KEY1, CFG_IMG_KEY2, CFG_IMG_KEY3};
    static const uint8_t kPng[] = {0x89, 'P', 'N', 'G'};
    if (raw.length < 16) return nil;
    if (memcmp(raw.bytes, kPng, 4) == 0) return [UIImage imageWithData:raw];
    for (const char *key : kKeys) {
        NSMutableData *d = [raw mutableCopy];
        uint8_t *b = (uint8_t *)d.mutableBytes;
        size_t n = strlen(key) / 2;
        auto hex = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; };
        for (size_t i = 0; i < d.length && i < 0x500; i++) b[i] ^= (uint8_t)(hex(key[i % n * 2]) * 16 + hex(key[i % n * 2 + 1]));
        if (memcmp(b, kPng, 4) == 0) return [UIImage imageWithData:d];
    }
    return nil;
}
static UIImage *QtPart(NSString *name) {
    static NSMutableDictionary<NSString *, UIImage *> *parts;
    if (!parts) parts = [NSMutableDictionary new];
    if (name.length == 0 || [name containsString:@"/"] || [name containsString:@"."]) return nil;
    UIImage *img = parts[name];
    if (!img) {
        NSString *path = [[[NSBundle mainBundle] resourcePath] stringByAppendingPathComponent:[NSString stringWithFormat:@"SpriteStudio2/UI/99_parts/png/%@.png", name]];
        img = QtDecode([NSData dataWithContentsOfFile:path]);
        if (img) parts[name] = img;
    }
    return img;
}
// A button or title plate: the ends keep their shape, only the middle stretches.
static UIImage *QtPlate(NSString *name, CGFloat cap, CGFloat height) {
    UIImage *img = QtPart(name);
    if (!img || height <= 0) return nil;
    CGFloat k = height / img.size.height;
    CGSize size = CGSizeMake(ceil(img.size.width * k), height);
    UIImage *small = [[[UIGraphicsImageRenderer alloc] initWithSize:size] imageWithActions:^(UIGraphicsImageRendererContext *c) {
        (void)c;
        [img drawInRect:CGRectMake(0, 0, size.width, size.height)];
    }];
    return [small resizableImageWithCapInsets:UIEdgeInsetsMake(0, ceil(cap * k), 0, ceil(cap * k)) resizingMode:UIImageResizingModeStretch];
}
static UIImageView *QtBox(CGRect frame, uint32_t top, uint32_t bottom, uint32_t edge, CGFloat radius) {
    UIImage *shade = [[[UIGraphicsImageRenderer alloc] initWithSize:CGSizeMake(4, 32)] imageWithActions:^(UIGraphicsImageRendererContext *c) {
        (void)c;
        for (int i = 0; i < 32; i++) {
            uint32_t rgb = 0;
            for (int s = 0; s <= 16; s += 8) rgb |= (uint32_t)(((top >> s & 255) * (31 - i) + (bottom >> s & 255) * i) / 31) << s;
            [QtColor(rgb) setFill];
            UIRectFill(CGRectMake(0, i, 4, 1));
        }
    }];
    UIImageView *v = [[UIImageView alloc] initWithFrame:frame];
    v.image = shade;
    v.contentMode = UIViewContentModeScaleToFill;
    v.clipsToBounds = YES;
    v.layer.cornerRadius = radius;
    v.layer.borderWidth = 1.5;
    v.layer.borderColor = QtColor(edge).CGColor;
    return v;
}

// A picture that only loads near the visible part of the page and lets go of it further away.
@interface ModQtPic : UIImageView
@property (nonatomic, copy) NSString *path;
@property (nonatomic, assign) BOOL near;
@end
@implementation ModQtPic
- (void)setNear:(BOOL)near {
    if (_near == near) return;
    _near = near;
    if (!near) { self.image = nil; return; }
    NSString *path = self.path;
    if (path.length == 0 || [path containsString:@".."]) return;
    UIImage *ready = [QtCache() objectForKey:path];
    if (ready) { self.image = ready; return; }
    __weak ModQtPic *me = self;
    void (^show)(UIImage *) = ^(UIImage *img) {
        if (!img) return;
        [QtCache() setObject:img forKey:path cost:(NSUInteger)(img.size.width * img.size.height * 4)];
        dispatch_async(dispatch_get_main_queue(), ^{ if (me.near) me.image = img; });
    };
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        NSString *dir = [NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"quick_tools"];
        NSString *file = [dir stringByAppendingPathComponent:[path stringByReplacingOccurrencesOfString:@"/" withString:@"_"]];
        NSData *saved = [NSData dataWithContentsOfFile:file];
        UIImage *old = saved ? QtDecode(saved) : nil;
        if (old) { show(old); return; }
        NSURL *url = [NSURL URLWithString:[kQtCdn stringByAppendingString:path]];
        if (!url) return;
        [[[NSURLSession sharedSession] dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *resp, NSError *err) {
            if (err || ![resp isKindOfClass:[NSHTTPURLResponse class]] || ((NSHTTPURLResponse *)resp).statusCode != 200) return;
            UIImage *img = QtDecode(data);
            if (!img) return;
            [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
            [data writeToFile:file atomically:YES];
            show(img);
        }] resume];
    });
}
@end

@interface ModQuickToolsVC : UIViewController <UITextFieldDelegate, UIScrollViewDelegate>
@property (nonatomic, strong) NSMutableArray<NSDictionary *> *pages;
@property (nonatomic, strong) UIView *card;
@property (nonatomic, strong) UITextField *field;
@property (nonatomic, strong) UIScrollView *scroll;
@property (nonatomic, strong) NSMutableArray<ModQtPic *> *pics;
@property (nonatomic, assign) BOOL busy;
@end

@implementation ModQuickToolsVC
- (NSString *)t:(NSString *)en ja:(NSString *)ja { return ModIsJapaneseMode() ? ja : en; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.pages = [NSMutableArray new];
    self.view.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.68];
    [self load:@"home" args:@{} replace:NO];
}

- (void)onClose {
    if (self.busy) return;
    [self dismissViewControllerAnimated:YES completion:nil];
}
- (void)onBack {
    if (self.busy || self.pages.count < 2) return;
    [self.pages removeLastObject];
    [self draw:nil];
}

- (void)send:(NSString *)action values:(NSDictionary *)values opId:(NSString *)opId retry:(BOOL)retry done:(void (^)(NSDictionary *, NSString *))done {
    double wait = mu_ios::WaitSecondsForPlayerRequest(CFAbsoluteTimeGetCurrent());
    if (wait > 0.0) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(wait * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            [self send:action values:values opId:opId retry:retry done:done];
        });
        return;
    }
    mu_ios::RecordRequestTime();
    [ModInventoryHud postFullToolAction:action values:values opId:opId timeout:90.0 completion:^(NSDictionary *resp, NSString *errMsg, BOOL isNet) {
        if (isNet && retry && opId) {  // same operation ID: the server never applies it twice
            [self send:action values:values opId:opId retry:NO done:done];
            return;
        }
        NSString *error = errMsg ?: (resp ? nil : @"");
        if (error && (isNet || error.length == 0)) error = [self t:@"Could not reach the server.\nPlease try again." ja:@"サーバーとの通信に失敗しました。\nもう一度お試しください。"];
        done(error ? nil : resp, error);
    }];
}

- (void)load:(NSString *)page args:(NSDictionary *)args replace:(BOOL)replace {
    if (self.busy) return;
    self.busy = YES;
    [self draw:[self t:@"Loading..." ja:@"読み込み中..."]];
    NSDictionary *values = @{@"page": page, @"args": args, @"lang": ModIsJapaneseMode() ? @"ja" : @"en"};
    [self send:@"private/collection/quick_view" values:values opId:nil retry:NO done:^(NSDictionary *r, NSString *error) {
        self.busy = NO;
        if (!r) {
            [self draw:nil];
            [self message:error];
            return;
        }
        NSMutableDictionary *p = [r mutableCopy];
        p[@"at"] = @{@"page": page, @"args": args};
        if (replace && self.pages.count > 0) [self.pages removeLastObject];
        [self.pages addObject:p];
        [self draw:nil];
    }];
}

- (void)apply:(NSDictionary *)action {
    if (self.busy) return;
    self.busy = YES;
    [self draw:[self t:@"Please wait..." ja:@"お待ちください..."]];
    NSMutableDictionary *values = [action mutableCopy];
    values[@"lang"] = ModIsJapaneseMode() ? @"ja" : @"en";
    [self send:@"private/collection/quick_apply" values:values opId:mu_ios::NewOpId32() retry:YES done:^(NSDictionary *r, NSString *error) {
        self.busy = NO;
        if ([r[@"refresh"] boolValue]) {
            int coins = [r[@"coins_after"] isKindOfClass:[NSNumber class]] ? [r[@"coins_after"] intValue] : -1;
            int ghosts = [r[@"ghosts_after"] isKindOfClass:[NSNumber class]] ? [r[@"ghosts_after"] intValue] : -1;
            mu_ios::QuickToolsChanged(r[@"units"] == nil || [r[@"units"] boolValue], coins, ghosts);
        }
        if ([r[@"view"] isKindOfClass:[NSDictionary class]]) {  // older pages show old amounts now: keep only the first one
            while (self.pages.count > 1) [self.pages removeLastObject];
            [self.pages addObject:r[@"view"]];
        }
        [self draw:nil];
        [self message:r ? QtText(r, @"message") : error];
    }];
}

- (void)message:(NSString *)text {
    if (text.length == 0) return;
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:nil message:text preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (UILabel *)label:(NSString *)text size:(CGFloat)size color:(UIColor *)color bold:(BOOL)bold width:(CGFloat)width {
    UILabel *l = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, width, 10)];
    l.numberOfLines = 0;
    l.text = text;
    l.textColor = color;
    l.font = bold ? [UIFont boldSystemFontOfSize:size] : [UIFont systemFontOfSize:size];
    CGSize fit = [l sizeThatFits:CGSizeMake(width, 4000)];
    l.frame = CGRectMake(0, 0, width, ceil(fit.height));
    return l;
}
- (UIButton *)button:(NSString *)title frame:(CGRect)frame plate:(NSString *)plate cap:(CGFloat)cap action:(SEL)action {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = frame;
    UIImage *back = QtPlate(plate, cap, frame.size.height);
    if (back) {
        [b setBackgroundImage:back forState:UIControlStateNormal];
    } else {
        b.backgroundColor = QtColor(0x0E5F73);
        b.layer.cornerRadius = 8;
    }
    b.titleLabel.font = [UIFont boldSystemFontOfSize:(frame.size.height > 44 ? 16 : 13)];
    b.titleLabel.adjustsFontSizeToFitWidth = YES;
    b.titleLabel.minimumScaleFactor = 0.6;
    b.titleLabel.shadowOffset = CGSizeMake(0, 1);
    b.titleEdgeInsets = UIEdgeInsetsMake(0, 8, 2, 8);
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    [b setTitleShadowColor:QtColor(0x33200A) forState:UIControlStateNormal];
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (UIImageView *)put:(UIImage *)img in:(UIView *)v frame:(CGRect)f {
    if (!img) return nil;
    UIImageView *i = [[UIImageView alloc] initWithFrame:f];
    i.image = img;
    i.contentMode = UIViewContentModeScaleAspectFit;
    [v addSubview:i];
    return i;
}
- (ModQtPic *)net:(NSString *)path in:(UIView *)v frame:(CGRect)f {
    ModQtPic *i = [[ModQtPic alloc] initWithFrame:f];
    i.path = path;
    i.contentMode = UIViewContentModeScaleAspectFit;
    [v addSubview:i];
    [self.pics addObject:i];
    return i;
}

// One unit (frame, face, stars, colour, OWNED), item or interface picture, with an amount in the corner.
- (void)icon:(NSDictionary *)o in:(UIView *)parent x:(CGFloat)x y:(CGFloat)y size:(CGFloat)w {
    if (![o isKindOfClass:[NSDictionary class]]) return;
    UIView *v = [[UIView alloc] initWithFrame:CGRectMake(x, y, w, w)];
    v.userInteractionEnabled = NO;
    [parent addSubview:v];
    NSString *kind = QtText(o, @"kind"), *img = QtText(o, @"img"), *amount = QtText(o, @"n");
    CGRect all = CGRectMake(0, 0, w, w);
    if ([kind isEqualToString:@"unit"]) {
        int rare = [o[@"rare"] isKindOfClass:[NSNumber class]] ? [o[@"rare"] intValue] : 1;
        rare = rare < 1 ? 1 : rare > 6 ? 6 : rare;
        [self put:QtPart([NSString stringWithFormat:@"pl_iconbase_00%d", rare < 2 ? 0 : rare - 2]) in:v frame:all];
        [self net:img in:v frame:CGRectMake(w * 0.08, w * 0.08, w * 0.84, w * 0.84)];
        [self put:QtPart([NSString stringWithFormat:@"img_star_00%d", rare - 1]) in:v frame:all];
        NSString *color = QtText(o, @"color");
        int c = [color isEqualToString:@"red"] ? 0 : [color isEqualToString:@"blue"] ? 1 : [color isEqualToString:@"green"] ? 2 : [color isEqualToString:@"yellow"] ? 3 : -1;
        if (c >= 0) [self put:QtPart([NSString stringWithFormat:@"ico_type_001_00%d", c]) in:v frame:CGRectMake(0, 0, w * 0.32, w * 0.32)];
    } else if ([kind isEqualToString:@"ui"]) {
        [self put:QtPart(img) in:v frame:all];
    } else {  // items have a wide empty border: draw them larger
        [self net:img in:v frame:CGRectMake(-w * 0.11, -w * 0.11, w * 1.22, w * 1.22)];
    }
    if ([o[@"own"] isKindOfClass:[NSNumber class]] && [o[@"own"] boolValue]) [self put:QtPart(@"ico_possession_000") in:v frame:CGRectMake(0, w * 0.6, w * 0.54, w * 0.4)];
    if (amount.length > 0) {
        UILabel *l = [self label:amount size:w * 0.2 color:UIColor.whiteColor bold:YES width:w];
        CGFloat need = [l sizeThatFits:CGSizeMake(1000, 100)].width + w * 0.14, lw = MIN(MAX(need, w * 0.3), w * 1.1);
        l.frame = CGRectMake(w - lw, w * 0.74, lw, w * 0.27);
        l.textAlignment = NSTextAlignmentCenter;
        l.adjustsFontSizeToFitWidth = YES;
        l.backgroundColor = QtColor(0xC21D10);
        l.layer.cornerRadius = w * 0.12;
        l.layer.borderWidth = 1.5;
        l.layer.borderColor = UIColor.whiteColor.CGColor;
        l.clipsToBounds = YES;
        [v addSubview:l];
    }
}
- (CGFloat)icons:(NSArray *)list in:(UIView *)v x:(CGFloat)x y:(CGFloat)y size:(CGFloat)size {
    NSUInteger n = 0;
    for (NSDictionary *o in list) {
        if (n == 6) break;
        [self icon:o in:v x:x + n++ * (size + 6) y:y size:size];
    }
    return n > 0 ? size : 0;
}
// 580 x 170 unless the name says otherwise (..._700x394.png).
- (CGFloat)bannerHeight:(NSString *)path width:(CGFloat)w {
    int a = 0, b = 0;
    for (const char *c = strchr(path.UTF8String ?: "", '_'); c; c = strchr(c + 1, '_'))
        if (sscanf(c, "_%dx%d", &a, &b) == 2 && a >= 100 && b >= 10) return floor(w * MIN(0.6, (double)b / a));
    return floor(w * 170 / 580);
}
- (void)banner:(NSString *)path in:(UIView *)v frame:(CGRect)f {
    ModQtPic *b = [self net:path in:v frame:f];
    b.backgroundColor = [QtColor(0x5A2D0C) colorWithAlphaComponent:0.13];
    b.clipsToBounds = YES;
    b.layer.cornerRadius = 7;
}

- (void)showPictures {
    CGFloat top = self.scroll.contentOffset.y, h = self.scroll.bounds.size.height;
    for (ModQtPic *v in self.pics) {
        CGRect r = [v convertRect:v.bounds toView:self.scroll];
        v.near = r.origin.y + r.size.height > top - h && r.origin.y < top + 2 * h;
    }
}
- (void)scrollViewDidScroll:(UIScrollView *)sv { (void)sv; [self showPictures]; }

// What the page is about: one large picture or a whole team. Returns its height.
- (CGFloat)hero:(NSDictionary *)h pay:(NSArray *)pay in:(UIView *)parent y:(CGFloat)y width:(CGFloat)W {
    UIImageView *box = QtBox(CGRectMake(0, y, W, 10), 0xFFE9A3, 0xE5B04E, 0xB98431, 11);
    [parent addSubview:box];
    BOOL pic = [h[@"icon"] isKindOfClass:[NSDictionary class]];
    CGFloat x = pic ? 98 : 12, w = W - x - 12, t = 9;
    UILabel *a = [self label:QtText(h, @"title") size:16 color:QtColor(0x5A2D0C) bold:YES width:w];
    a.frame = CGRectMake(x, t, w, a.frame.size.height);
    [box addSubview:a];
    t += a.frame.size.height + 3;
    CGFloat team = [self icons:QtList(h, @"icons") in:box x:x y:t + 3 size:54];
    if (team > 0) t += team + 8;
    if (QtText(h, @"text").length > 0) {
        UILabel *b = [self label:QtText(h, @"text") size:12 color:QtColor(0x8A5A2C) bold:YES width:w];
        b.frame = CGRectMake(x, t, w, b.frame.size.height);
        [box addSubview:b];
        t += b.frame.size.height + 3;
    }
    CGFloat cost = [self icons:pay in:box x:x y:t + 3 size:46];
    if (cost > 0) t += cost + 6;
    CGFloat H = MAX(t + 7, pic ? 94.0 : 0.0);
    if (pic) [self icon:h[@"icon"] in:box x:10 y:(H - 78) * 0.5 size:78];
    box.frame = CGRectMake(0, y, W, H);
    return H;
}

// Results: four pictures per line. Returns the height.
- (CGFloat)grid:(NSArray *)rows in:(UIView *)parent y:(CGFloat)y width:(CGFloat)W {
    UIImageView *box = QtBox(CGRectMake(0, y, W, 10), 0xFFF6D8, 0xECD295, 0xB98431, 11);
    [parent addSubview:box];
    CGFloat cell = (W - 8) / 4, top = 9, tall = 0;
    for (NSUInteger i = 0; i < rows.count; i++) {
        NSDictionary *r = rows[i];
        if (![r isKindOfClass:[NSDictionary class]]) continue;
        if (i % 4 == 0 && i > 0) { top += tall + 8; tall = 0; }
        CGFloat x = 4 + cell * (i % 4), t = 65;
        [self icon:r[@"icon"] in:box x:x + (cell - 62) * 0.5 y:top size:62];
        NSString *name = QtText(r, @"name");
        for (int k = 0; k < 2; k++) {
            NSString *words = k ? QtText(r, @"tag") : name.length > 0 ? name : QtText(r, @"title");
            if (words.length == 0) continue;
            UILabel *l = [self label:words size:11 color:QtColor(k ? 0xD2320A : 0x5A2D0C) bold:YES width:cell - 4];
            l.textAlignment = NSTextAlignmentCenter;
            CGFloat lh = MIN(l.frame.size.height, 42.0);
            l.frame = CGRectMake(x + 2, top + t, cell - 4, lh);
            [box addSubview:l];
            t += lh;
        }
        tall = MAX(tall, t);
    }
    box.frame = CGRectMake(0, y, W, top + tall + 9);
    return top + tall + 9;
}

- (CGFloat)row:(NSDictionary *)r index:(NSUInteger)i in:(UIView *)parent y:(CGFloat)y width:(CGFloat)W {
    BOOL opens = [r[@"go"] isKindOfClass:[NSDictionary class]], pic = [r[@"icon"] isKindOfClass:[NSDictionary class]], stamped = pic && [r[@"icon"][@"own"] isKindOfClass:[NSNumber class]] && [r[@"icon"][@"own"] boolValue];
    NSString *tagText = stamped ? @"" : QtText(r, @"tag"), *sub = QtText(r, @"text"), *banner = QtText(r, @"banner");  // an owned unit already carries the OWNED stamp
    NSArray *team = QtList(r, @"icons");
    UIButton *line = [UIButton buttonWithType:UIButtonTypeCustom];
    UIImageView *box = QtBox(CGRectMake(0, 0, W, 10), 0xFFF6D8, 0xECD295, 0xB98431, 11);
    [line addSubview:box];
    CGFloat start = 6, size = banner.length > 0 ? 40 : 56;
    if (banner.length > 0) {
        CGFloat bw = W - 12, bh = [self bannerHeight:banner width:bw];
        [self banner:banner in:box frame:CGRectMake(6, 6, bw, bh)];
        start += bh + 3;
    }
    CGFloat x = pic ? 9 + size + 9 : 12, right = opens ? 28 : 10, tagW = tagText.length > 0 ? 76 : 0, w = W - x - right - tagW, t = start + 3;
    UILabel *a = [self label:QtText(r, @"title") size:14 color:QtColor(0x5A2D0C) bold:YES width:w];
    a.frame = CGRectMake(x, t, w, a.frame.size.height);
    [box addSubview:a];
    t += a.frame.size.height + 2;
    if (team.count > 0) {
        t += [self icons:team in:box x:x y:t + 3 size:54] + 5;
    } else if (sub.length > 0) {
        UILabel *b = [self label:sub size:12 color:QtColor(0x8A5A2C) bold:YES width:w];
        b.frame = CGRectMake(x, t, w, b.frame.size.height);
        [box addSubview:b];
        t += b.frame.size.height + 2;
    }
    BOOL full = YES;
    if ([r[@"bar"] isKindOfClass:[NSNumber class]]) {
        CGFloat part = MIN(MAX([r[@"bar"] intValue], 0), 100) / 100.0;
        full = part >= 1.0;
        UIView *back = [[UIView alloc] initWithFrame:CGRectMake(x, t + 2, w, 9)], *fill = [[UIView alloc] initWithFrame:CGRectMake(0, 0, w * part, 9)];
        back.backgroundColor = [QtColor(0x8A5A2C) colorWithAlphaComponent:0.33];
        fill.backgroundColor = QtColor(full ? 0x5DBD33 : 0xF38E22);
        back.layer.cornerRadius = 4.5;
        back.clipsToBounds = YES;
        [back addSubview:fill];
        [box addSubview:back];
        t += 13;
    }
    CGFloat h = MAX(t + 8, start + (pic ? size + 6 : 0)), mid = (start + h - 6) * 0.5;
    if (pic) [self icon:r[@"icon"] in:box x:9 y:mid - size * 0.5 size:size];
    if (tagW > 0) {
        UILabel *tag = [self label:tagText size:12 color:QtColor(full ? 0x2B8A16 : 0xD2320A) bold:YES width:tagW];
        tag.numberOfLines = 1;
        tag.frame = CGRectMake(W - right - tagW + 4, mid - 10, tagW - 6, 20);
        tag.textAlignment = NSTextAlignmentRight;
        tag.adjustsFontSizeToFitWidth = YES;
        tag.minimumScaleFactor = 0.6;
        [box addSubview:tag];
    }
    if (opens) [self put:QtPart(@"ico_arrow_001") in:box frame:CGRectMake(W - 25, mid - 12, 16, 24)];
    box.frame = CGRectMake(0, 0, W, h);
    line.frame = CGRectMake(0, y, W, h);
    line.tag = (NSInteger)i;
    line.userInteractionEnabled = opens;
    [line addTarget:self action:@selector(onRow:) forControlEvents:UIControlEventTouchUpInside];
    [parent addSubview:line];
    return h;
}

- (void)draw:(NSString *)wait {
    [self.card removeFromSuperview];
    self.field = nil;
    self.scroll.delegate = nil;
    self.pics = [NSMutableArray new];
    NSDictionary *p = self.pages.lastObject ?: @{};
    CGSize screen = self.view.bounds.size;
    CGFloat W = MIN(screen.width - 24.0, 440.0), H = MIN(screen.height - 120.0, 640.0), inner = W - 24.0;
    UIImageView *card = QtBox(CGRectMake((screen.width - W) * 0.5, (screen.height - H) * 0.5, W, H), 0x7A4218, 0x4F270C, 0xE6B84A, 16);
    card.userInteractionEnabled = YES;
    [self.view addSubview:card];
    self.card = card;

    UIImageView *bar = [[UIImageView alloc] initWithFrame:CGRectMake(12, 10, inner, 44)];
    bar.image = QtPlate(@"pl_com_001", 60, 44);
    [card addSubview:bar];
    if (self.pages.count > 1) [card addSubview:[self button:[self t:@"Back" ja:@"戻る"] frame:CGRectMake(12, 13, 66, 38) plate:@"bt_com_001_002" cap:28 action:@selector(onBack)]];
    NSString *title = QtText(p, @"title");
    UILabel *head = [[UILabel alloc] initWithFrame:CGRectMake(82, 10, W - 164, 42)];
    head.text = title.length > 0 ? title : [self t:@"Quick Tools" ja:@"クイックツール"];
    head.textColor = UIColor.whiteColor;
    head.shadowColor = QtColor(0x5B0000);
    head.shadowOffset = CGSizeMake(0, 1);
    head.textAlignment = NSTextAlignmentCenter;
    head.numberOfLines = 2;
    head.font = [UIFont boldSystemFontOfSize:16];
    head.adjustsFontSizeToFitWidth = YES;
    head.minimumScaleFactor = 0.6;
    [card addSubview:head];
    [card addSubview:[self button:[self t:@"Close" ja:@"閉じる"] frame:CGRectMake(W - 78, 13, 66, 38) plate:@"bt_com_001_002" cap:28 action:@selector(onClose)]];

    CGFloat top = 62.0;
    if (wait) {
        UILabel *w = [[UILabel alloc] initWithFrame:CGRectMake(12, top, inner, H - top - 14)];
        w.text = wait;
        w.textAlignment = NSTextAlignmentCenter;
        w.textColor = QtColor(0xFFEEC0);
        w.font = [UIFont boldSystemFontOfSize:14];
        [card addSubview:w];
        return;
    }
    if ([p[@"search"] boolValue] && p[@"at"]) {  // not on a page that came back after a change
        UITextField *f = [[UITextField alloc] initWithFrame:CGRectMake(12, top, inner - 88, 38)];
        f.text = QtText(p, @"query");
        f.placeholder = [self t:@"Search by name" ja:@"名前で検索"];
        f.textColor = UIColor.blackColor;
        f.font = [UIFont systemFontOfSize:14];
        f.borderStyle = UITextBorderStyleRoundedRect;
        f.backgroundColor = UIColor.whiteColor;
        f.autocorrectionType = UITextAutocorrectionTypeNo;
        f.returnKeyType = UIReturnKeySearch;
        f.delegate = self;
        [card addSubview:f];
        self.field = f;
        [card addSubview:[self button:[self t:@"Search" ja:@"検索"] frame:CGRectMake(W - 12 - 82, top, 82, 38) plate:@"bt_com_001_002" cap:28 action:@selector(onSearch)]];
        top += 46.0;
    }

    UIScrollView *scroll = [[UIScrollView alloc] initWithFrame:CGRectMake(12, top, inner, H - top - 12)];
    [card addSubview:scroll];
    self.scroll = scroll;
    CGFloat y = 0.0;
    NSDictionary *hero = [p[@"hero"] isKindOfClass:[NSDictionary class]] ? p[@"hero"] : nil;
    NSArray *rows = QtList(p, @"rows"), *buttons = QtList(p, @"buttons");
    NSString *note = QtText(p, @"note"), *said = hero ? QtText(hero, @"text") : @"", *banner = QtText(p, @"banner");
    if (banner.length > 0) {
        CGFloat bh = [self bannerHeight:banner width:inner];
        [self banner:banner in:scroll frame:CGRectMake(0, y, inner, bh)];
        y += bh + 8;
    }
    if (hero) y += [self hero:hero pay:QtList(p, @"pay") in:scroll y:y width:inner] + 8;
    if (hero && [note hasPrefix:said]) {  // already in the box above
        note = [[note substringFromIndex:said.length] stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@".。\n "]];
    } else if (hero && buttons.count > 0) {
        note = @"";
    }
    if (note.length > 0) {
        UILabel *l = [self label:note size:13 color:QtColor(0xFFEEC0) bold:YES width:inner - 4];
        l.frame = CGRectMake(2, y, inner - 4, l.frame.size.height);
        [scroll addSubview:l];
        y += l.frame.size.height + 8;
    }
    if ([p[@"grid"] isKindOfClass:[NSNumber class]] && [p[@"grid"] boolValue]) {
        if (rows.count > 0) y += [self grid:rows in:scroll y:y width:inner] + 8;
    } else {
        for (NSUInteger i = 0; i < rows.count; i++)
            if ([rows[i] isKindOfClass:[NSDictionary class]]) y += [self row:rows[i] index:i in:scroll y:y width:inner] + 6;
    }
    for (NSUInteger i = 0; i < buttons.count; i++) {
        if (![buttons[i] isKindOfClass:[NSDictionary class]]) continue;
        UIButton *b = [self button:QtText(buttons[i], @"label") frame:CGRectMake(0, y, inner, 52) plate:(i == 0 ? @"bt_com_002_003" : @"bt_com_004") cap:40 action:@selector(onButton:)];
        b.tag = (NSInteger)i;
        [scroll addSubview:b];
        y += 60;
    }
    NSString *empty = QtText(p, @"empty");
    if (rows.count == 0 && buttons.count == 0 && empty.length > 0) {
        UILabel *l = [self label:empty size:14 color:UIColor.whiteColor bold:YES width:inner];
        l.frame = CGRectMake(0, y + 12, inner, l.frame.size.height);
        [scroll addSubview:l];
        y += l.frame.size.height + 24;
    }
    scroll.contentSize = CGSizeMake(inner, y);
    scroll.delegate = self;
    [self showPictures];
}

- (void)onRow:(UIButton *)b {
    NSArray *rows = QtList(self.pages.lastObject, @"rows");
    if (self.busy || b.tag < 0 || b.tag >= (NSInteger)rows.count) return;
    NSDictionary *go = rows[(NSUInteger)b.tag][@"go"];
    if (![go isKindOfClass:[NSDictionary class]]) return;
    [self load:QtText(go, @"page") args:([go[@"args"] isKindOfClass:[NSDictionary class]] ? go[@"args"] : @{}) replace:NO];
}

- (void)onButton:(UIButton *)b {
    NSArray *buttons = QtList(self.pages.lastObject, @"buttons");
    if (self.busy || b.tag < 0 || b.tag >= (NSInteger)buttons.count) return;
    NSDictionary *it = buttons[(NSUInteger)b.tag], *action = it[@"do"];
    if (![action isKindOfClass:[NSDictionary class]]) return;
    NSString *yes = QtText(it, @"yes");
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:nil message:QtText(it, @"ask") preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:[self t:@"Cancel" ja:@"キャンセル"] style:UIAlertActionStyleCancel handler:nil]];
    [ac addAction:[UIAlertAction actionWithTitle:(yes.length > 0 ? yes : @"OK") style:UIAlertActionStyleDefault handler:^(UIAlertAction *x) {
        (void)x;
        [self apply:action];
    }]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)onSearch {
    NSDictionary *at = self.pages.lastObject[@"at"];
    if (self.busy || ![at isKindOfClass:[NSDictionary class]]) return;
    NSString *q = self.field.text ?: @"";
    if (q.length > 40) q = [q substringToIndex:40];
    NSMutableDictionary *args = [at[@"args"] mutableCopy];
    args[@"q"] = q;
    [self.field resignFirstResponder];
    [self load:at[@"page"] args:args replace:YES];
}
- (BOOL)textFieldShouldReturn:(UITextField *)f {
    (void)f;
    [self onSearch];
    return YES;
}
@end

static void OpenQuickTools(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        UIViewController *top = gLogWindow.rootViewController;
        while (top.presentedViewController) top = top.presentedViewController;
        if (!top || [top isKindOfClass:[ModQuickToolsVC class]]) return;
        ModQuickToolsVC *vc = [ModQuickToolsVC new];
        vc.modalPresentationStyle = UIModalPresentationOverFullScreen;
        vc.modalTransitionStyle = UIModalTransitionStyleCrossDissolve;
        [top presentViewController:vc animated:YES completion:nil];
    });
}
