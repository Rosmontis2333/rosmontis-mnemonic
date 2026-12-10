#import <UIKit/UIKit.h>
#include "PadDerivation.h"
#include <math.h>

static UILabel *Label(NSString *text, UIFontTextStyle style) {
    UILabel *label=[UILabel new];
    label.text=text;
    label.font=[UIFont preferredFontForTextStyle:style];
    label.adjustsFontForContentSizeCategory=YES;
    label.numberOfLines=0;
    return label;
}

static UITextField *Field(NSString *label, UIKeyboardType keyboard) {
    UITextField *field=[UITextField new];
    field.borderStyle=UITextBorderStyleRoundedRect;
    field.font=[UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    field.adjustsFontForContentSizeCategory=YES;
    field.placeholder=label;
    field.accessibilityLabel=label;
    field.keyboardType=keyboard;
    field.autocorrectionType=UITextAutocorrectionTypeNo;
    field.autocapitalizationType=UITextAutocapitalizationTypeNone;
    field.spellCheckingType=UITextSpellCheckingTypeNo;
    field.smartDashesType=UITextSmartDashesTypeNo;
    field.smartQuotesType=UITextSmartQuotesTypeNo;
    field.smartInsertDeleteType=UITextSmartInsertDeleteTypeNo;
    [field.heightAnchor constraintGreaterThanOrEqualToConstant:44].active=YES;
    return field;
}

static BOOL ReadNumber(UITextField *field,double defaultValue,double max,BOOL whole,double *out) {
    NSString *text=[field.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(text.length==0) { *out=defaultValue; return YES; }
    NSScanner *scanner=[NSScanner scannerWithString:[text stringByReplacingOccurrencesOfString:@"," withString:@"."]];
    scanner.locale=[NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    double value;
    if(![scanner scanDouble:&value] || !scanner.isAtEnd || !isfinite(value) ||
       value<=0 || value>max || (whole && value!=floor(value)))return NO;
    *out=value;
    return YES;
}

static BOOL CopyUTF8(NSString *text,char *out,size_t capacity,size_t *length) {
    CFStringRef string=(__bridge CFStringRef)(text ?: @"");
    CFIndex characters=CFStringGetLength(string),bytes=0;
    CFIndex converted=CFStringGetBytes(string,CFRangeMake(0,characters),kCFStringEncodingUTF8,0,
                                          false,(UInt8 *)out,(CFIndex)capacity,&bytes);
    if(converted!=characters)return NO;
    *length=(size_t)bytes;
    return YES;
}

@interface PadViewController : UIViewController <UITextFieldDelegate>
- (void)clearOnBackground;
@end

@implementation PadViewController {
    UIScrollView *_scroll;
    UIStackView *_content, *_settings, *_result;
    UITextField *_input, *_passphrase, *_memory, *_iterations, *_lanes;
    UILabel *_configuration, *_status, *_mnemonic, *_evm, *_zpub, *_passphraseStatus;
    UIButton *_settingsButton, *_action, *_cancel;
    UIProgressView *_progress;
    NSTimer *_timer;
    PadDerivation *_job;
    BOOL _running, _discardResult;
}

- (UIButton *)button:(NSString *)title selector:(SEL)selector prominent:(BOOL)prominent {
    UIButton *button=[UIButton buttonWithType:UIButtonTypeSystem];
    button.configuration=prominent ? UIButtonConfiguration.filledButtonConfiguration
                                    : UIButtonConfiguration.plainButtonConfiguration;
    UIButtonConfiguration *configuration=button.configuration;
    configuration.title=title;
    button.configuration=configuration;
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:44].active=YES;
    [button addTarget:self action:selector forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (UIView *)resultHeading:(NSString *)title value:(UILabel *)value expires:(BOOL)expires {
    UILabel *heading=Label(title,UIFontTextStyleHeadline);
    heading.accessibilityTraits|=UIAccessibilityTraitHeader;
    UIButtonConfiguration *configuration=[UIButtonConfiguration plainButtonConfiguration];
    configuration.title=@"复制";
    __weak PadViewController *controller=self;
    UIAction *copy=[UIAction actionWithHandler:^(__kindof UIAction *action) {
        (void)action;
        NSString *text=value.text;
        if(text.length==0)return;
        NSDate *expiration=expires ? [NSDate dateWithTimeIntervalSinceNow:60] : nil;
        [UIPasteboard.generalPasteboard setObjects:@[text] localOnly:YES expirationDate:expiration];
        NSString *status=expires ? @"已复制助记词，60 秒后过期。"
                                 : [NSString stringWithFormat:@"已复制 %@。",title];
        [controller showStatus:status];
        UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification,status);
    }];
    UIButton *button=[UIButton buttonWithConfiguration:configuration primaryAction:copy];
    button.accessibilityLabel=[@"复制 " stringByAppendingString:title];
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:44].active=YES;
    [button setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    [button setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    UIStackView *row=[[UIStackView alloc] initWithArrangedSubviews:@[heading,button]];
    row.alignment=UIStackViewAlignmentCenter;
    row.spacing=8;
    return row;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor=UIColor.systemBackgroundColor;
    _scroll=[UIScrollView new];
    _scroll.keyboardDismissMode=UIScrollViewKeyboardDismissModeInteractive;
    _scroll.translatesAutoresizingMaskIntoConstraints=NO;
    [self.view addSubview:_scroll];
    UILayoutGuide *safe=self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_scroll.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [_scroll.bottomAnchor constraintEqualToAnchor:self.view.keyboardLayoutGuide.topAnchor],
        [_scroll.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor],
        [_scroll.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor]
    ]];

    _content=[UIStackView new];
    _content.axis=UILayoutConstraintAxisVertical;
    _content.spacing=12;
    _content.translatesAutoresizingMaskIntoConstraints=NO;
    [_scroll addSubview:_content];
    UILayoutGuide *layout=_scroll.contentLayoutGuide;
    UILayoutGuide *frame=_scroll.frameLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [_content.topAnchor constraintEqualToAnchor:layout.topAnchor constant:28],
        [_content.bottomAnchor constraintEqualToAnchor:layout.bottomAnchor constant:-28],
        [layout.widthAnchor constraintEqualToAnchor:frame.widthAnchor],
        [_content.leadingAnchor constraintEqualToAnchor:layout.leadingAnchor constant:24],
        [_content.trailingAnchor constraintEqualToAnchor:layout.trailingAnchor constant:-24]
    ]];

    UILabel *title=Label(@"Rosmontis",UIFontTextStyleLargeTitle);
    title.accessibilityTraits|=UIAccessibilityTraitHeader;
    [_content addArrangedSubview:title];
    _configuration=Label(@"",UIFontTextStyleFootnote);
    _configuration.textColor=UIColor.secondaryLabelColor;
    [_content addArrangedSubview:_configuration];
    _settingsButton=[self button:@"Argon2d 设置" selector:@selector(toggleSettings) prominent:NO];
    [_content addArrangedSubview:_settingsButton];
    _memory=Field(@"内存大小 GB",UIKeyboardTypeDecimalPad);
    _iterations=Field(@"迭代次数",UIKeyboardTypeNumberPad);
    _lanes=Field(@"并行度",UIKeyboardTypeNumberPad);
    _memory.text=@((double)ROSMONTIS_MEMORY_KIB/1048576.0).stringValue;
    _iterations.text=@(ROSMONTIS_ITERATIONS).stringValue;
    _lanes.text=@(ROSMONTIS_LANES).stringValue;
    _settings=[[UIStackView alloc] initWithArrangedSubviews:@[
        Label(@"内存大小 GB",UIFontTextStyleFootnote),_memory,
        Label(@"迭代次数",UIFontTextStyleFootnote),_iterations,
        Label(@"并行度",UIFontTextStyleFootnote),_lanes]];
    _settings.axis=UILayoutConstraintAxisVertical;
    _settings.spacing=6;
    _settings.hidden=YES;
    [_content addArrangedSubview:_settings];

    _input=Field(@"原始字符串",UIKeyboardTypeDefault);
    _input.returnKeyType=UIReturnKeyNext;
    _input.delegate=self;
    [_content addArrangedSubview:_input];
    _passphrase=Field(@"BIP39 passphrase（可选）",UIKeyboardTypeDefault);
    _passphrase.textContentType=@"";
    _passphrase.returnKeyType=UIReturnKeyGo;
    _passphrase.delegate=self;
    _passphrase.hidden=YES;
    [_content addArrangedSubview:_passphrase];

    _action=[self button:@"继续" selector:@selector(advance) prominent:YES];
    [_content addArrangedSubview:_action];
    _cancel=[self button:@"返回" selector:@selector(reset) prominent:NO];
    _cancel.hidden=YES;
    [_content addArrangedSubview:_cancel];
    _progress=[[UIProgressView alloc] initWithProgressViewStyle:UIProgressViewStyleDefault];
    _progress.hidden=YES;
    [_content addArrangedSubview:_progress];
    _status=Label(@"",UIFontTextStyleFootnote);
    _status.textColor=UIColor.secondaryLabelColor;
    _status.hidden=YES;
    [_content addArrangedSubview:_status];
    _mnemonic=Label(@"",UIFontTextStyleBody);
    _evm=Label(@"",UIFontTextStyleBody);
    _zpub=Label(@"",UIFontTextStyleBody);
    _passphraseStatus=Label(@"",UIFontTextStyleFootnote);
    _passphraseStatus.textColor=UIColor.secondaryLabelColor;
    for(UILabel *label in @[_mnemonic,_evm,_zpub]) {
        label.font=[UIFont monospacedSystemFontOfSize:17 weight:UIFontWeightRegular];
        label.lineBreakMode=NSLineBreakByCharWrapping;
    }
    _result=[[UIStackView alloc] initWithArrangedSubviews:@[
        [self resultHeading:@"24 个 BIP39 英文助记词" value:_mnemonic expires:YES],_mnemonic,
        [self resultHeading:@"EVM 地址" value:_evm expires:NO],_evm,
        [self resultHeading:@"Bitcoin 主网 zpub" value:_zpub expires:NO],_zpub,
        _passphraseStatus]];
    _result.axis=UILayoutConstraintAxisVertical;
    _result.spacing=10;
    _result.hidden=YES;
    [_content addArrangedSubview:_result];
    [self showDefaults];
}

- (void)showDefaults {
    double memory, iterations, lanes;
    if([self readMemory:&memory iterations:&iterations lanes:&lanes]) {
        uint32_t kib=(uint32_t)(memory*1048576.0);
        _configuration.text=[NSString stringWithFormat:@"Argon2d · %.9g GiB（%u KiB） · %u 轮 · 并行度 %u",
            (double)kib/1048576.0,kib,(unsigned)iterations,(unsigned)lanes];
    }
}

- (BOOL)readMemory:(double *)memory iterations:(double *)iterations lanes:(double *)lanes {
    return ReadNumber(_memory,(double)ROSMONTIS_MEMORY_KIB/1048576.0,4095,NO,memory)
        && ReadNumber(_iterations,ROSMONTIS_ITERATIONS,UINT32_MAX,YES,iterations)
        && ReadNumber(_lanes,ROSMONTIS_LANES,256,YES,lanes)
        && (uint32_t)(*memory*1048576.0)>=8*(uint32_t)*lanes;
}

- (void)setActionTitle:(NSString *)title {
    UIButtonConfiguration *configuration=_action.configuration;
    configuration.title=title;
    _action.configuration=configuration;
}

- (void)toggleSettings {
    _settings.hidden=!_settings.hidden;
    if(_settings.hidden) { [self.view endEditing:YES]; [self showDefaults]; }
}

- (void)showStatus:(NSString *)text {
    _status.text=text;
    _status.hidden=text.length==0;
}

- (BOOL)textFieldShouldReturn:(UITextField *)field {
    (void)field;
    [self advance];
    return NO;
}

- (void)advance {
    if(_running)return;
    if(!_result.hidden) { [self reset]; return; }
    if(!_job) { [self acceptInput]; return; }
    [self startCalculation];
}

- (void)acceptInput {
    double memory, iterations, lanes;
    if(![self readMemory:&memory iterations:&iterations lanes:&lanes]) {
        _settings.hidden=NO;
        [self showStatus:@"请检查设置。内存至少需要并行度 × 8 KiB。"];
        return;
    }
    _job=locked_alloc(sizeof(*_job));
    if(!_job) {
        _input.text=@"";
        [self showStatus:@"无法锁定输入内存。"];
        return;
    }
    atomic_init(&_job->stage,0);
    atomic_init(&_job->completed,0);
    _job->memory_kib=(uint32_t)(memory*1048576.0);
    _job->iterations=(uint32_t)iterations;
    _job->lanes=(uint32_t)lanes;
    if(!CopyUTF8(_input.text,_job->input,sizeof(_job->input)-1,&_job->input_len)) {
        [self reset];
        [self showStatus:@"原始字符串超过输入上限或无法转换为 UTF-8。"];
        return;
    }
    _input.text=@"";
    _input.hidden=YES;
    _settingsButton.hidden=YES;
    _settings.hidden=YES;
    [self showDefaults];
    [self showStatus:@""];
    _passphrase.hidden=NO;
    _cancel.hidden=NO;
    [self setActionTitle:@"生成"];
    [_passphrase becomeFirstResponder];
}

- (void)startCalculation {
    if(!CopyUTF8(_passphrase.text,_job->passphrase,sizeof(_job->passphrase),&_job->passphrase_len)) {
        _passphrase.text=@"";
        wipe(_job->passphrase,sizeof(_job->passphrase));
        [self showStatus:@"Passphrase 上限是 1000 个 UTF-8 字节。"];
        return;
    }
    _passphrase.text=@"";
    [self.view endEditing:YES];
    _passphrase.hidden=YES;
    _cancel.hidden=YES;
    _action.enabled=NO;
    _progress.progress=0;
    _progress.hidden=NO;
    _running=YES;
    _discardResult=NO;
    PadDerivation *job=_job;
    [self showStatus:@"正在锁定 Argon2d 工作区…"];
    _timer=[NSTimer scheduledTimerWithTimeInterval:0.15 target:self selector:@selector(updateProgress:)
                                          userInfo:nil repeats:YES];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0), ^{
        secure_thread *thread;
        void *result=NULL;
        PadStatus status=PAD_MEMORY_UNAVAILABLE;
        BOOL canRelease=YES;
        if(secure_thread_create(&thread,pad_derive,job)==0) {
            canRelease=secure_thread_join(thread,&result)==0;
            status=canRelease ? (PadStatus)(intptr_t)result : PAD_ARGON_FAILED;
        }
        dispatch_async(dispatch_get_main_queue(), ^{ [self completed:status canRelease:canRelease]; });
    });
}

- (void)updateProgress:(NSTimer *)timer {
    (void)timer;
    uint32_t stage=atomic_load(&_job->stage);
    if(stage==1) {
        [self showStatus:@"阶段 1/3 · SHA-512 → SHA-256"];
    } else if(stage==2) {
        uint32_t completed=atomic_load(&_job->completed);
        _progress.progress=(float)completed/_job->iterations;
        [self showStatus:[NSString stringWithFormat:@"Argon2d · %u/%u 轮（%.1f%%） · %.1f 秒",
            completed,_job->iterations,100.0*completed/_job->iterations,
            monotonic_seconds()-_job->argon_start]];
    } else if(stage==3) {
        _progress.progress=1;
        [self showStatus:@"阶段 3/3 · SHA3-512 → SHA3-256 → BIP39"];
    }
}

- (void)completed:(PadStatus)status canRelease:(BOOL)canRelease {
    [_timer invalidate]; _timer=nil;
    _running=NO;
    if(!canRelease) { _job=NULL; [self reset]; [self showStatus:@"计算线程异常，请重新打开应用。"]; return; }
    if(_discardResult) { [self reset]; return; }
    if(status!=PAD_OK) {
        [self reset];
        NSString *message=status==PAD_MEMORY_UNAVAILABLE
            ? @"此设备无法锁定要求的内存。可在 Argon2d 设置里手动降低内存。"
            : status==PAD_ARGON_FAILED ? @"Argon2d 计算失败。也可尝试降低并行度。"
                                       : @"无法完成钱包派生。";
        [self showStatus:message];
        return;
    }
    _mnemonic.text=[NSString stringWithUTF8String:_job->mnemonic];
    _evm.text=[NSString stringWithUTF8String:_job->wallet.evm];
    _zpub.text=[NSString stringWithUTF8String:_job->wallet.zpub];
    _passphraseStatus.text=_job->passphrase_len ? @"BIP39 passphrase · 已使用" : @"BIP39 passphrase · 空";
    locked_free(_job,sizeof(*_job)); _job=NULL;
    _result.hidden=NO;
    _progress.hidden=YES;
    [self showStatus:@""];
    _action.enabled=YES;
    [self setActionTitle:@"清除结果"];
}

- (void)reset {
    if(_running)return;
    locked_free(_job,sizeof(*_job)); _job=NULL;
    _input.text=@""; _passphrase.text=@"";
    _mnemonic.text=nil; _evm.text=nil; _zpub.text=nil;
    _result.hidden=YES;
    _progress.hidden=YES;
    _input.hidden=NO;
    _settingsButton.hidden=NO;
    _passphrase.hidden=YES;
    _cancel.hidden=YES;
    _action.enabled=YES;
    [self setActionTitle:@"继续"];
    [self showStatus:@""];
}

- (void)clearOnBackground {
    if(_running) {
        _discardResult=YES;
    } else {
        [self.view endEditing:YES];
        [self reset];
    }
}
@end

@interface PadSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic,strong) UIWindow *window;
@end

@implementation PadSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session
      options:(UISceneConnectionOptions *)connectionOptions {
    (void)session;
    (void)connectionOptions;
    if(![scene isKindOfClass:UIWindowScene.class])return;
    self.window=[[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController=[PadViewController new];
    [self.window makeKeyAndVisible];
}
- (void)sceneWillResignActive:(UIScene *)scene {
    (void)scene;
    [(PadViewController *)self.window.rootViewController clearOnBackground];
}
@end

@interface PadAppDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation PadAppDelegate
@end

int main(int argc,char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc,argv,nil,NSStringFromClass(PadAppDelegate.class));
    }
}
