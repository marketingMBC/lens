/**
 * Catálogo de SDKs de terceros reconocibles por prefijo de paquete Java/Kotlin (Android) y por
 * nombre de framework / clase Objective-C (iOS). Datos nuestros (confiables).
 *
 * Orden: de más específico a más genérico; un paquete cuenta para el PRIMER prefijo que calza.
 */

export interface SdkRule {
  /** Prefijo de paquete con punto final (`com.google.firebase.crashlytics.`). */
  prefix: string;
  sdk: string;
  category: "analítica" | "atribución" | "anuncios" | "crashes" | "push" | "pagos" | "framework" | "red" | "nube" | "login" | "soporte" | "ar/3d" | "ml" | "utilidad";
}

export const ANDROID_SDKS: readonly SdkRule[] = Object.freeze([
  { prefix: "com.google.firebase.crashlytics.", sdk: "Firebase Crashlytics", category: "crashes" },
  { prefix: "com.crashlytics.", sdk: "Firebase Crashlytics", category: "crashes" },
  { prefix: "com.google.firebase.analytics.", sdk: "Firebase Analytics", category: "analítica" },
  { prefix: "com.google.firebase.messaging.", sdk: "Firebase Cloud Messaging", category: "push" },
  { prefix: "com.google.firebase.firestore.", sdk: "Firebase Firestore", category: "nube" },
  { prefix: "com.google.firebase.database.", sdk: "Firebase Realtime Database", category: "nube" },
  { prefix: "com.google.firebase.auth.", sdk: "Firebase Auth", category: "login" },
  { prefix: "com.google.firebase.remoteconfig.", sdk: "Firebase Remote Config", category: "utilidad" },
  { prefix: "com.google.firebase.", sdk: "Firebase", category: "nube" },
  { prefix: "com.google.android.gms.ads.", sdk: "Google Mobile Ads (AdMob)", category: "anuncios" },
  { prefix: "com.google.android.gms.maps.", sdk: "Google Maps", category: "utilidad" },
  { prefix: "com.google.android.gms.auth.", sdk: "Google Sign-In", category: "login" },
  { prefix: "com.google.android.gms.", sdk: "Google Play Services", category: "utilidad" },
  { prefix: "com.google.mlkit.", sdk: "Google ML Kit", category: "ml" },
  { prefix: "com.google.ar.core.", sdk: "ARCore", category: "ar/3d" },
  { prefix: "com.facebook.react.", sdk: "React Native", category: "framework" },
  { prefix: "com.facebook.hermes.", sdk: "Hermes (React Native)", category: "framework" },
  { prefix: "com.facebook.ads.", sdk: "Meta Audience Network", category: "anuncios" },
  { prefix: "com.facebook.appevents.", sdk: "Facebook SDK (App Events)", category: "analítica" },
  { prefix: "com.facebook.login.", sdk: "Facebook Login", category: "login" },
  { prefix: "com.facebook.soloader.", sdk: "SoLoader (Meta)", category: "utilidad" },
  { prefix: "com.facebook.", sdk: "Facebook SDK", category: "analítica" },
  { prefix: "com.appsflyer.", sdk: "AppsFlyer", category: "atribución" },
  { prefix: "com.adjust.sdk.", sdk: "Adjust", category: "atribución" },
  { prefix: "io.branch.", sdk: "Branch", category: "atribución" },
  { prefix: "com.kochava.", sdk: "Kochava", category: "atribución" },
  { prefix: "com.onesignal.", sdk: "OneSignal", category: "push" },
  { prefix: "com.pusher.", sdk: "Pusher", category: "push" },
  { prefix: "io.sentry.", sdk: "Sentry", category: "crashes" },
  { prefix: "com.bugsnag.", sdk: "Bugsnag", category: "crashes" },
  { prefix: "com.instabug.", sdk: "Instabug", category: "crashes" },
  { prefix: "com.datadog.", sdk: "Datadog", category: "crashes" },
  { prefix: "com.newrelic.", sdk: "New Relic", category: "crashes" },
  { prefix: "com.microsoft.appcenter.", sdk: "App Center", category: "crashes" },
  { prefix: "com.stripe.", sdk: "Stripe", category: "pagos" },
  { prefix: "com.mercadopago.", sdk: "Mercado Pago", category: "pagos" },
  { prefix: "com.mercadolibre.android.", sdk: "Mercado Libre / Mercado Pago", category: "pagos" },
  { prefix: "com.paypal.", sdk: "PayPal", category: "pagos" },
  { prefix: "com.braintreepayments.", sdk: "Braintree", category: "pagos" },
  { prefix: "cl.transbank.", sdk: "Transbank", category: "pagos" },
  { prefix: "com.kushkipagos.", sdk: "Kushki", category: "pagos" },
  { prefix: "com.revenuecat.", sdk: "RevenueCat", category: "pagos" },
  { prefix: "com.android.billingclient.", sdk: "Google Play Billing", category: "pagos" },
  { prefix: "com.unity3d.ads.", sdk: "Unity Ads", category: "anuncios" },
  { prefix: "com.unity3d.services.", sdk: "Unity Ads/Services", category: "anuncios" },
  { prefix: "com.unity3d.player.", sdk: "Unity", category: "framework" },
  { prefix: "com.unity3d.", sdk: "Unity", category: "framework" },
  { prefix: "io.flutter.", sdk: "Flutter", category: "framework" },
  { prefix: "mono.android.", sdk: "Xamarin / .NET MAUI", category: "framework" },
  { prefix: "mono.", sdk: "Xamarin / .NET MAUI", category: "framework" },
  { prefix: "org.apache.cordova.", sdk: "Cordova", category: "framework" },
  { prefix: "com.getcapacitor.", sdk: "Capacitor", category: "framework" },
  { prefix: "expo.modules.", sdk: "Expo", category: "framework" },
  { prefix: "host.exp.exponent.", sdk: "Expo", category: "framework" },
  { prefix: "com.amplitude.", sdk: "Amplitude", category: "analítica" },
  { prefix: "com.mixpanel.", sdk: "Mixpanel", category: "analítica" },
  { prefix: "com.segment.analytics.", sdk: "Segment", category: "analítica" },
  { prefix: "com.braze.", sdk: "Braze", category: "push" },
  { prefix: "com.appboy.", sdk: "Braze (Appboy)", category: "push" },
  { prefix: "com.clevertap.", sdk: "CleverTap", category: "push" },
  { prefix: "com.moengage.", sdk: "MoEngage", category: "push" },
  { prefix: "com.posthog.", sdk: "PostHog", category: "analítica" },
  { prefix: "com.heapanalytics.", sdk: "Heap", category: "analítica" },
  { prefix: "com.hotjar.", sdk: "Hotjar", category: "analítica" },
  { prefix: "com.uxcam.", sdk: "UXCam", category: "analítica" },
  { prefix: "com.smartlook.", sdk: "Smartlook", category: "analítica" },
  { prefix: "io.intercom.", sdk: "Intercom", category: "soporte" },
  { prefix: "zendesk.", sdk: "Zendesk", category: "soporte" },
  { prefix: "com.zendesk.", sdk: "Zendesk", category: "soporte" },
  { prefix: "com.applovin.", sdk: "AppLovin", category: "anuncios" },
  { prefix: "com.ironsource.", sdk: "ironSource", category: "anuncios" },
  { prefix: "com.vungle.", sdk: "Vungle (Liftoff)", category: "anuncios" },
  { prefix: "com.chartboost.", sdk: "Chartboost", category: "anuncios" },
  { prefix: "com.inmobi.", sdk: "InMobi", category: "anuncios" },
  { prefix: "com.bytedance.sdk.", sdk: "Pangle (ByteDance)", category: "anuncios" },
  { prefix: "com.tiktok.", sdk: "TikTok SDK", category: "analítica" },
  { prefix: "com.huawei.hms.", sdk: "Huawei Mobile Services", category: "utilidad" },
  { prefix: "com.amazonaws.", sdk: "AWS SDK", category: "nube" },
  { prefix: "com.amplifyframework.", sdk: "AWS Amplify", category: "nube" },
  { prefix: "io.github.jan.supabase.", sdk: "Supabase (Kotlin)", category: "nube" },
  { prefix: "io.realm.", sdk: "Realm", category: "nube" },
  { prefix: "com.auth0.", sdk: "Auth0", category: "login" },
  { prefix: "com.okta.", sdk: "Okta", category: "login" },
  { prefix: "com.twilio.", sdk: "Twilio", category: "utilidad" },
  { prefix: "io.agora.", sdk: "Agora", category: "utilidad" },
  { prefix: "de.exitgames.", sdk: "Photon", category: "red" },
  { prefix: "com.vuforia.", sdk: "Vuforia", category: "ar/3d" },
  { prefix: "org.tensorflow.lite.", sdk: "TensorFlow Lite", category: "ml" },
  { prefix: "com.airbnb.lottie.", sdk: "Lottie", category: "utilidad" },
  { prefix: "okhttp3.", sdk: "OkHttp", category: "red" },
  { prefix: "retrofit2.", sdk: "Retrofit", category: "red" },
  { prefix: "io.ktor.", sdk: "Ktor", category: "red" },
  { prefix: "com.bumptech.glide.", sdk: "Glide", category: "utilidad" },
  { prefix: "io.reactivex.", sdk: "RxJava", category: "utilidad" },
]);

export interface IosSdkRule {
  /** Nombre del framework (sin `.framework`) o regex sobre él. */
  match: RegExp;
  sdk: string;
}

export const IOS_FRAMEWORK_SDKS: readonly IosSdkRule[] = Object.freeze([
  { match: /^FirebaseCrashlytics$/, sdk: "Firebase Crashlytics" },
  { match: /^FirebaseAnalytics$/, sdk: "Firebase Analytics" },
  { match: /^FirebaseMessaging$/, sdk: "Firebase Cloud Messaging" },
  { match: /^Firebase/, sdk: "Firebase" },
  { match: /^GoogleMobileAds$/, sdk: "Google Mobile Ads (AdMob)" },
  { match: /^GoogleMaps/, sdk: "Google Maps" },
  { match: /^GoogleSignIn$/, sdk: "Google Sign-In" },
  { match: /^FBSDK|^FBAEMKit$|^FBAudienceNetwork$/, sdk: "Facebook SDK" },
  { match: /^AppsFlyerLib$/, sdk: "AppsFlyer" },
  { match: /^Adjust(Sdk)?$/, sdk: "Adjust" },
  { match: /^Branch$/, sdk: "Branch" },
  { match: /^OneSignal/, sdk: "OneSignal" },
  { match: /^Sentry/, sdk: "Sentry" },
  { match: /^Bugsnag/, sdk: "Bugsnag" },
  { match: /^Instabug/, sdk: "Instabug" },
  { match: /^Datadog/, sdk: "Datadog" },
  { match: /^NewRelic/, sdk: "New Relic" },
  { match: /^Stripe/, sdk: "Stripe" },
  { match: /^MercadoPago/, sdk: "Mercado Pago" },
  { match: /^PayPal|^Braintree/, sdk: "PayPal / Braintree" },
  { match: /^RevenueCat$/, sdk: "RevenueCat" },
  { match: /^UnityFramework$/, sdk: "Unity" },
  { match: /^UnityAds$/, sdk: "Unity Ads" },
  { match: /^Flutter$/, sdk: "Flutter" },
  { match: /^App$/, sdk: "Flutter (código Dart AOT)" },
  { match: /^React$|^React-Core$|^RCT/, sdk: "React Native" },
  { match: /^hermes(vm)?$/, sdk: "Hermes (React Native)" },
  { match: /^Capacitor/, sdk: "Capacitor" },
  { match: /^Cordova$/, sdk: "Cordova" },
  { match: /^Xamarin|^Mono/, sdk: "Xamarin / .NET MAUI" },
  { match: /^Amplitude/, sdk: "Amplitude" },
  { match: /^Mixpanel/, sdk: "Mixpanel" },
  { match: /^Segment/, sdk: "Segment" },
  { match: /^Braze|^Appboy/, sdk: "Braze" },
  { match: /^CleverTap/, sdk: "CleverTap" },
  { match: /^Intercom/, sdk: "Intercom" },
  { match: /^Zendesk/, sdk: "Zendesk" },
  { match: /^AppLovin/, sdk: "AppLovin" },
  { match: /^Alamofire$/, sdk: "Alamofire" },
  { match: /^AFNetworking$/, sdk: "AFNetworking" },
  { match: /^Kingfisher$/, sdk: "Kingfisher" },
  { match: /^SDWebImage/, sdk: "SDWebImage" },
  { match: /^Lottie$/, sdk: "Lottie" },
  { match: /^Realm/, sdk: "Realm" },
  { match: /^Auth0$/, sdk: "Auth0" },
  { match: /^Supabase|^PostgREST$|^GoTrue$/, sdk: "Supabase (Swift)" },
  { match: /^AWS|^Amplify/, sdk: "AWS SDK / Amplify" },
  { match: /^Agora/, sdk: "Agora" },
  { match: /^TwilioVideo|^TwilioVoice/, sdk: "Twilio" },
  { match: /^Vuforia/, sdk: "Vuforia" },
  { match: /^TensorFlowLite/, sdk: "TensorFlow Lite" },
]);

/** Prefijos de clase Objective-C/Swift en strings del ejecutable (SDK enlazado estáticamente). */
export const IOS_CLASS_MARKERS: ReadonlyArray<[RegExp, string]> = Object.freeze([
  [/\bFIRApp\b|\bFIRAnalytics\b/, "Firebase"],
  [/\bFIRCrashlytics\b/, "Firebase Crashlytics"],
  [/\bFBSDKApplicationDelegate\b|\bFBSDKAppEvents\b/, "Facebook SDK"],
  [/\bAppsFlyerLib\b/, "AppsFlyer"],
  [/\bADJConfig\b|\bAdjustSdk\b/, "Adjust"],
  [/\bOneSignal\b/, "OneSignal"],
  [/\bSentrySDK\b/, "Sentry"],
  [/\bSTPAPIClient\b|\bStripeAPI\b/, "Stripe"],
  [/\bGADMobileAds\b/, "Google Mobile Ads (AdMob)"],
  [/\bRCTBridge\b|\bRCTRootView\b/, "React Native"],
  [/\bFlutterEngine\b/, "Flutter"],
  [/\bUnityFramework\b/, "Unity"],
  [/\bMPMercadoPago|\bMercadoPagoCheckout\b/, "Mercado Pago"],
]);

/** Agrupa paquetes Java (`com.foo.bar.Clase`) por SDK y cuenta clases. */
export function matchAndroidSdks(classes: Iterable<string>): Array<{ sdk: string; category: string; classes: number; prefix: string }> {
  const counts = new Map<string, { sdk: string; category: string; classes: number; prefix: string }>();
  for (const c of classes) {
    for (const r of ANDROID_SDKS) {
      if (c.startsWith(r.prefix)) {
        const cur = counts.get(r.sdk);
        if (cur !== undefined) cur.classes++;
        else counts.set(r.sdk, { sdk: r.sdk, category: r.category, classes: 1, prefix: r.prefix });
        break;
      }
    }
  }
  return [...counts.values()].sort((a, b) => b.classes - a.classes);
}

export function matchIosFramework(name: string): string | undefined {
  return IOS_FRAMEWORK_SDKS.find((r) => r.match.test(name))?.sdk;
}
