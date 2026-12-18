// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room PreferenceLoader bridge for iOS 27+ Preferences.app.
//
// In iOS 27.2.1, Settings ("General") migrated from PSGGeneralController to SwiftUI
// (GeneralSettingsListItemProvider), so legacy PreferenceLoader 2.2.8's hook on
// -[PSGGeneralController specifiers] is never invoked. When tweaks are enabled,
// this dylib adds a compact, draggable "Tweaks" pill inside Preferences.app that
// presents a native PSRootController / PSListController populated via libprefs.dylib
// so every installed tweak preference bundle (e.g. Choicy, Cylinder Reborn,
// VisibleIsland) opens, pushes sub-controllers, and saves settings natively.

#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

extern int proc_pidpath(int pid, void *buffer, uint32_t buffersize);
extern int proc_listpids(uint32_t type, uint32_t typeinfo, void *buffer, int buffersize);

@protocol IDroidPSSpecifier <NSObject>
- (void)setProperty:(id)value forKey:(NSString *)key;
- (NSString *)name;
@end

@protocol IDroidPSSpecifierClass <NSObject>
- (BOOL)environmentPassesPreferenceLoaderFilter:(NSDictionary *)filter;
- (id<IDroidPSSpecifier>)groupSpecifierWithName:(NSString *)name;
@end

@protocol IDroidPSRootController <NSObject>
- (instancetype)initWithTitle:(NSString *)title identifier:(NSString *)identifier;
@end

@protocol IDroidPSListController <NSObject>
- (NSArray *)specifiers;
- (NSArray *)specifiersFromEntry:(NSDictionary *)entry
    sourcePreferenceLoaderBundlePath:(NSString *)bundlePath
                               title:(NSString *)title;
- (void)setRootController:(id)rootController;
- (void)setParentController:(id)parentController;
- (void)idroidDismiss:(id)sender;
- (void)idroidRespring:(id)sender;
@end

static const NSInteger kButtonTag = 0x54574B53;  // 'TWKS'
static const char kSpecifiersAssocKey = 0;

static NSArray<NSString *> *preferenceLoaderDirectories(void) {
  return @[
    @"/var/jb/Library/PreferenceLoader/Preferences",
    @"/private/var/jb/Library/PreferenceLoader/Preferences",
  ];
}

static void ensurePreferencesFrameworksLoaded(void) {
  Class listCls = NSClassFromString(@"PSListController");
  if (listCls &&
      [listCls instancesRespondToSelector:@selector(
                   specifiersFromEntry:sourcePreferenceLoaderBundlePath:title:)]) {
    return;
  }

  static const char *const kLibs[] = {
      "/System/Library/PrivateFrameworks/Preferences.framework/Preferences",
      "/System/Library/PrivateFrameworks/Settings/GeneralSettingsUI.framework/GeneralSettingsUI",
      "/var/jb/usr/lib/libprefs.dylib",
      "/private/var/jb/usr/lib/libprefs.dylib",
      "/var/jb/usr/lib/TweakInject/PreferenceLoader.dylib",
      "/private/var/jb/usr/lib/TweakInject/PreferenceLoader.dylib",
      "/var/jb/usr/lib/libaltlist.dylib",
      "/private/var/jb/usr/lib/libaltlist.dylib",
  };
  for (size_t i = 0; i < sizeof(kLibs) / sizeof(kLibs[0]); ++i) {
    dlopen(kLibs[i], RTLD_NOW | RTLD_GLOBAL);
  }
}

static NSArray<NSString *> *collectPreferencePlistPaths(void) {
  NSFileManager *fm = [NSFileManager defaultManager];
  NSMutableArray<NSString *> *result = [NSMutableArray array];
  NSMutableSet<NSString *> *seenResolved = [NSMutableSet set];
  NSMutableSet<NSString *> *seenRel = [NSMutableSet set];

  for (NSString *rawDir in preferenceLoaderDirectories()) {
    NSString *dir = [rawDir stringByResolvingSymlinksInPath] ?: rawDir;
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:dir isDirectory:&isDir] || !isDir) continue;
    NSArray<NSString *> *subpaths = [fm subpathsOfDirectoryAtPath:dir error:nil];
    if (!subpaths.count) {
      subpaths = [fm contentsOfDirectoryAtPath:dir error:nil];
    }
    for (NSString *rel in subpaths) {
      if (![[rel pathExtension] isEqualToString:@"plist"]) continue;
      if ([seenRel containsObject:rel]) continue;
      NSString *full = [[dir stringByAppendingPathComponent:rel] stringByResolvingSymlinksInPath];
      if (!full.length || [seenResolved containsObject:full]) continue;
      [seenRel addObject:rel];
      [seenResolved addObject:full];
      [result addObject:full];
    }
  }
  return result;
}

static id idroid_tweaks_specifiers(id self, SEL _cmd) {
  (void)_cmd;
  id cached = objc_getAssociatedObject(self, &kSpecifiersAssocKey);
  if (cached) return cached;
  @try {
    id ivarVal = [self valueForKey:@"_specifiers"];
    if (ivarVal) return ivarVal;
  } @catch (NSException *exception) {
    (void)exception;
  }

  ensurePreferencesFrameworksLoaded();
  Class psSpecCls = NSClassFromString(@"PSSpecifier");
  id<IDroidPSSpecifierClass> specMeta = (id<IDroidPSSpecifierClass>)psSpecCls;
  id<IDroidPSListController> listSelf = (id<IDroidPSListController>)self;

  NSMutableArray *loaded = [NSMutableArray array];
  NSArray<NSString *> *plistPaths = collectPreferencePlistPaths();

  for (NSString *fullPath in plistPaths) {
    NSDictionary *pl = [NSDictionary dictionaryWithContentsOfFile:fullPath];
    if (![pl isKindOfClass:[NSDictionary class]]) continue;

    id filter = pl[@"filter"];
    if ([filter isKindOfClass:[NSDictionary class]] && specMeta &&
        [specMeta respondsToSelector:@selector(environmentPassesPreferenceLoaderFilter:)]) {
      if (![specMeta environmentPassesPreferenceLoaderFilter:(NSDictionary *)filter]) continue;
    }

    NSDictionary *entry = pl[@"entry"];
    if (![entry isKindOfClass:[NSDictionary class]]) continue;
    id entryFilter = entry[@"filter"];
    if ([entryFilter isKindOfClass:[NSDictionary class]] && specMeta &&
        [specMeta respondsToSelector:@selector(environmentPassesPreferenceLoaderFilter:)]) {
      if (![specMeta environmentPassesPreferenceLoaderFilter:(NSDictionary *)entryFilter]) {
        continue;
      }
    }

    NSString *title = [[fullPath lastPathComponent] stringByDeletingPathExtension];
    NSString *sourceBundlePath = [fullPath stringByDeletingLastPathComponent];
    if ([listSelf respondsToSelector:@selector(
                      specifiersFromEntry:sourcePreferenceLoaderBundlePath:title:)]) {
      NSArray *specs = [listSelf specifiersFromEntry:entry
                    sourcePreferenceLoaderBundlePath:sourceBundlePath
                                               title:title];
      if ([specs isKindOfClass:[NSArray class]]) {
        [loaded addObjectsFromArray:specs];
      }
    }
  }

  [loaded sortUsingComparator:^NSComparisonResult(id a, id b) {
    id<IDroidPSSpecifier> sa = (id<IDroidPSSpecifier>)a;
    id<IDroidPSSpecifier> sb = (id<IDroidPSSpecifier>)b;
    NSString *na = [sa respondsToSelector:@selector(name)] ? [sa name] : @"";
    NSString *nb = [sb respondsToSelector:@selector(name)] ? [sb name] : @"";
    if (![na isKindOfClass:[NSString class]]) na = @"";
    if (![nb isKindOfClass:[NSString class]]) nb = @"";
    return [na localizedCaseInsensitiveCompare:nb];
  }];

  if (specMeta && [specMeta respondsToSelector:@selector(groupSpecifierWithName:)]) {
    NSString *header = loaded.count > 0 ? @"Tweaks" : @"No Tweak Preferences";
    id<IDroidPSSpecifier> grp = [specMeta groupSpecifierWithName:header];
    if (grp) {
      if (loaded.count == 0 && [grp respondsToSelector:@selector(setProperty:forKey:)]) {
        [grp setProperty:@"Install PreferenceLoader and tweaks with Settings bundles in Sileo to "
                         @"configure them here."
                  forKey:@"footerText"];
      }
      [loaded insertObject:grp atIndex:0];
    }
  }

  objc_setAssociatedObject(self, &kSpecifiersAssocKey, loaded, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
  @try {
    [self setValue:loaded forKey:@"_specifiers"];
  } @catch (NSException *exception) {
    (void)exception;
  }
  return loaded;
}

static void restartSpringBoardFromPreferences(void) {
  int bytes = proc_listpids(1 /* PROC_ALL_PIDS */, 0, NULL, 0);
  if (bytes <= 0) return;
  size_t count = (size_t)bytes / sizeof(int32_t) + 32;
  int32_t *pids = (int32_t *)calloc(count, sizeof(int32_t));
  if (!pids) return;
  int got = proc_listpids(1, 0, pids, (int)(count * sizeof(int32_t)));
  size_t n = got > 0 ? (size_t)got / sizeof(int32_t) : 0;
  for (size_t i = 0; i < n; ++i) {
    if (pids[i] <= 1) continue;
    char p[4096];
    if (proc_pidpath(pids[i], p, (uint32_t)sizeof(p)) > 0 &&
        strcmp(p, "/System/Library/CoreServices/SpringBoard.app/SpringBoard") == 0) {
      kill(pids[i], SIGKILL);
    }
  }
  free(pids);
}

@interface IDroidTweaksLauncher : NSObject <UIAdaptivePresentationControllerDelegate>
@property(nonatomic, assign) BOOL customPosition;
@property(nonatomic, weak) UIViewController *presentedModal;
+ (instancetype)shared;
- (void)installButtonIfNeeded;
- (void)setButtonHidden:(BOOL)hidden;
- (void)openTweaks:(id)sender;
- (void)handlePan:(UIPanGestureRecognizer *)pan;
@end

static void idroid_tweaks_dismiss(id self, SEL _cmd, id sender) {
  (void)_cmd;
  (void)sender;
  if ([self isKindOfClass:[UIViewController class]]) {
    [(UIViewController *)self dismissViewControllerAnimated:YES
                                                 completion:^{
                                                   [[IDroidTweaksLauncher shared]
                                                       setButtonHidden:NO];
                                                 }];
  }
}

static void idroid_tweaks_respring(id self, SEL _cmd, id sender) {
  (void)_cmd;
  if (![self isKindOfClass:[UIViewController class]]) return;
  UIViewController *vc = (UIViewController *)self;
  UIAlertController *sheet =
      [UIAlertController alertControllerWithTitle:@"Restart SpringBoard"
                                          message:@"Apply updated tweak settings now?"
                                   preferredStyle:UIAlertControllerStyleActionSheet];
  [sheet addAction:[UIAlertAction actionWithTitle:@"Respring"
                                            style:UIAlertActionStyleDestructive
                                          handler:^(UIAlertAction *action) {
                                            (void)action;
                                            restartSpringBoardFromPreferences();
                                          }]];
  [sheet addAction:[UIAlertAction actionWithTitle:@"Cancel"
                                            style:UIAlertActionStyleCancel
                                          handler:nil]];
  UIPopoverPresentationController *pop = sheet.popoverPresentationController;
  if (pop) {
    if ([sender isKindOfClass:[UIBarButtonItem class]]) {
      pop.barButtonItem = (UIBarButtonItem *)sender;
    } else {
      pop.sourceView = vc.view;
      pop.sourceRect = CGRectMake(24.0, 24.0, 1.0, 1.0);
    }
  }
  [vc presentViewController:sheet animated:YES completion:nil];
}

static Class ensureTweaksListControllerClass(void) {
  ensurePreferencesFrameworksLoaded();
  Class existing = NSClassFromString(@"IDroidTweaksListController");
  if (existing) return existing;
  Class base = NSClassFromString(@"PSListController");
  if (!base) return nil;
  Class cls = objc_allocateClassPair(base, "IDroidTweaksListController", 0);
  if (!cls) return nil;
  class_addMethod(cls, @selector(specifiers), (IMP)idroid_tweaks_specifiers, "@@:");
  class_addMethod(cls, @selector(idroidDismiss:), (IMP)idroid_tweaks_dismiss, "v@:@");
  class_addMethod(cls, @selector(idroidRespring:), (IMP)idroid_tweaks_respring, "v@:@");
  objc_registerClassPair(cls);
  return cls;
}

static UIWindow *activePreferencesWindow(void) {
  UIApplication *app = [UIApplication sharedApplication];
  for (UIScene *scene in app.connectedScenes) {
    if (![scene isKindOfClass:[UIWindowScene class]]) continue;
    UIWindowScene *ws = (UIWindowScene *)scene;
    for (UIWindow *w in ws.windows) {
      if (w.isKeyWindow && !w.hidden && w.rootViewController) return w;
    }
    for (UIWindow *w in ws.windows) {
      if (!w.hidden && w.rootViewController) return w;
    }
  }
  return nil;
}

static UIViewController *topViewController(UIViewController *root) {
  UIViewController *cur = root;
  while (cur.presentedViewController && !cur.presentedViewController.isBeingDismissed) {
    cur = cur.presentedViewController;
  }
  return cur;
}

static CGRect clampedButtonFrame(UIWindow *win, CGRect cur, BOOL customPosition) {
  UIEdgeInsets safe = win.safeAreaInsets;
  CGSize b = win.bounds.size;
  CGFloat w = cur.size.width > 0 ? cur.size.width : 88.0;
  CGFloat h = cur.size.height > 0 ? cur.size.height : 34.0;
  CGFloat minX = safe.left + 12.0;
  CGFloat maxX = MAX(minX, b.width - safe.right - w - 16.0);
  CGFloat minY = MAX(safe.top + 8.0, 14.0);
  CGFloat maxY = MAX(minY, b.height - safe.bottom - h - 20.0);
  if (!customPosition) {
    return CGRectMake(maxX, maxY, w, h);
  }
  CGFloat x = MIN(MAX(cur.origin.x, minX), maxX);
  CGFloat y = MIN(MAX(cur.origin.y, minY), maxY);
  return CGRectMake(x, y, w, h);
}

@implementation IDroidTweaksLauncher

+ (instancetype)shared {
  static IDroidTweaksLauncher *inst = nil;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    inst = [[IDroidTweaksLauncher alloc] init];
  });
  return inst;
}

- (void)setButtonHidden:(BOOL)hidden {
  UIWindow *win = activePreferencesWindow();
  UIView *btn = [win viewWithTag:kButtonTag];
  if (btn) {
    btn.hidden = hidden;
    if (!hidden) [win bringSubviewToFront:btn];
  }
}

- (void)presentationControllerDidDismiss:(UIPresentationController *)presentationController {
  (void)presentationController;
  self.presentedModal = nil;
  [self setButtonHidden:NO];
}

- (void)installButtonIfNeeded {
  UIWindow *win = activePreferencesWindow();
  if (!win || win.bounds.size.width < 100.0 || win.bounds.size.height < 100.0) return;

  BOOL modalAlive = self.presentedModal != nil &&
                    self.presentedModal.presentingViewController != nil &&
                    !self.presentedModal.isBeingDismissed;
  if (!modalAlive) self.presentedModal = nil;

  UIView *existing = [win viewWithTag:kButtonTag];
  if (existing) {
    existing.frame = clampedButtonFrame(win, existing.frame, self.customPosition);
    existing.hidden = modalAlive;
    if (!modalAlive) [win bringSubviewToFront:existing];
    return;
  }

  UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
  btn.tag = kButtonTag;
  [btn setTitle:@"Tweaks" forState:UIControlStateNormal];
  [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
  btn.titleLabel.font = [UIFont systemFontOfSize:13.5 weight:UIFontWeightSemibold];
  btn.backgroundColor = [UIColor colorWithRed:0.04 green:0.52 blue:1.0 alpha:0.92];
  btn.layer.cornerRadius = 17.0;
  btn.layer.shadowColor = [UIColor blackColor].CGColor;
  btn.layer.shadowOpacity = 0.28;
  btn.layer.shadowRadius = 6.0;
  btn.layer.shadowOffset = CGSizeMake(0, 2);
  btn.autoresizingMask =
      UIViewAutoresizingFlexibleLeftMargin | UIViewAutoresizingFlexibleTopMargin;
  btn.frame = clampedButtonFrame(win, CGRectMake(0, 0, 88.0, 34.0), NO);

  [btn addTarget:self action:@selector(openTweaks:) forControlEvents:UIControlEventTouchUpInside];
  UIPanGestureRecognizer *pan =
      [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(handlePan:)];
  [btn addGestureRecognizer:pan];

  btn.hidden = modalAlive;
  [win addSubview:btn];
  if (!modalAlive) [win bringSubviewToFront:btn];
}

- (void)handlePan:(UIPanGestureRecognizer *)pan {
  UIView *v = pan.view;
  UIView *sup = v.superview;
  if (!v || !sup) return;
  CGPoint d = [pan translationInView:sup];
  [pan setTranslation:CGPointZero inView:sup];
  CGRect b = sup.bounds;
  UIEdgeInsets safe = sup.safeAreaInsets;
  CGFloat hw = v.bounds.size.width * 0.5;
  CGFloat hh = v.bounds.size.height * 0.5;
  CGFloat minX = safe.left + hw + 8.0;
  CGFloat maxX = MAX(minX, b.size.width - safe.right - hw - 8.0);
  CGFloat minY = safe.top + hh + 8.0;
  CGFloat maxY = MAX(minY, b.size.height - safe.bottom - hh - 8.0);
  v.center = CGPointMake(MIN(MAX(v.center.x + d.x, minX), maxX),
                         MIN(MAX(v.center.y + d.y, minY), maxY));
  self.customPosition = YES;
}

- (void)openTweaks:(id)sender {
  (void)sender;
  UIWindow *win = activePreferencesWindow();
  if (!win || !win.rootViewController) return;
  if (self.presentedModal && self.presentedModal.presentingViewController &&
      !self.presentedModal.isBeingDismissed) {
    return;
  }
  UIViewController *presenter = topViewController(win.rootViewController);

  Class cls = ensureTweaksListControllerClass();
  if (!cls) return;
  UIViewController *vc = [[cls alloc] init];
  if (!vc) return;
  vc.title = @"Tweaks";
  vc.navigationItem.leftBarButtonItem =
      [[UIBarButtonItem alloc] initWithTitle:@"Respring"
                                       style:UIBarButtonItemStylePlain
                                      target:vc
                                      action:@selector(idroidRespring:)];
  vc.navigationItem.rightBarButtonItem =
      [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemDone
                                                    target:vc
                                                    action:@selector(idroidDismiss:)];

  UINavigationController *nav = nil;
  Class rootCls = NSClassFromString(@"PSRootController");
  if (rootCls && [rootCls isSubclassOfClass:[UINavigationController class]] &&
      [rootCls instancesRespondToSelector:@selector(initWithTitle:identifier:)]) {
    id<IDroidPSRootController> allocedRoot = (id<IDroidPSRootController>)[rootCls alloc];
    id rootObj = [allocedRoot initWithTitle:@"Tweaks" identifier:@"dev.idroid.tweaks"];
    if ([rootObj isKindOfClass:[UINavigationController class]]) {
      nav = (UINavigationController *)rootObj;
      id<IDroidPSListController> listVC = (id<IDroidPSListController>)vc;
      if ([listVC respondsToSelector:@selector(setRootController:)]) {
        [listVC setRootController:nav];
      }
      if ([listVC respondsToSelector:@selector(setParentController:)]) {
        [listVC setParentController:nav];
      }
      [nav setViewControllers:@[ vc ] animated:NO];
    }
  }
  if (!nav) {
    nav = [[UINavigationController alloc] initWithRootViewController:vc];
  }

  nav.modalPresentationStyle = UIModalPresentationFormSheet;
  nav.presentationController.delegate = self;
  self.presentedModal = nav;
  [self setButtonHidden:YES];
  [presenter presentViewController:nav
                          animated:YES
                        completion:^{
                          if (!nav.presentingViewController) {
                            self.presentedModal = nil;
                            [self setButtonHidden:NO];
                          }
                        }];
}

@end

__attribute__((constructor))
static void idroid_prefloader_init(void) {
  @autoreleasepool {
    NSString *proc = [NSProcessInfo processInfo].processName ?: @"";
    if (![proc isEqualToString:@"Preferences"]) return;
    NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
    NSArray<NSNotificationName> *events = @[
      UIApplicationDidBecomeActiveNotification,
      UISceneDidActivateNotification,
      UIWindowDidBecomeKeyNotification,
    ];
    for (NSNotificationName name in events) {
      [nc addObserverForName:name
                      object:nil
                       queue:[NSOperationQueue mainQueue]
                  usingBlock:^(NSNotification *note) {
                    (void)note;
                    [[IDroidTweaksLauncher shared] installButtonIfNeeded];
                  }];
    }
    const double delays[] = {0.4, 1.2, 2.5};
    for (size_t i = 0; i < sizeof(delays) / sizeof(delays[0]); ++i) {
      dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delays[i] * NSEC_PER_SEC)),
                     dispatch_get_main_queue(), ^{
                       [[IDroidTweaksLauncher shared] installButtonIfNeeded];
                     });
    }
  }
}
