package com.adam.nativebridge;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.speech.RecognitionListener;
import android.speech.RecognizerIntent;
import android.speech.SpeechRecognizer;
import android.speech.tts.TextToSpeech;
import java.util.ArrayList;
import java.util.Locale;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

public class VoiceService {
    private final Context context;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private SpeechRecognizer recognizer;
    private TextToSpeech tts;
    private volatile String transcript = "";

    public VoiceService(Context c) {
        context = c.getApplicationContext();
        mainHandler.post(() -> tts = new TextToSpeech(context, status -> {
            if (status == TextToSpeech.SUCCESS) tts.setLanguage(Locale.forLanguageTag("ar-SA"));
        }));
    }

    private JSONObject onMain(Callable<JSONObject> action) throws Exception {
        if (Looper.myLooper() == Looper.getMainLooper()) return action.call();
        AtomicReference<JSONObject> result = new AtomicReference<>();
        AtomicReference<Exception> error = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        mainHandler.post(() -> {
            try { result.set(action.call()); }
            catch (Exception e) { error.set(e); }
            finally { done.countDown(); }
        });
        if (!done.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("VOICE_MAIN_THREAD_TIMEOUT");
        if (error.get() != null) throw error.get();
        return result.get();
    }

    public JSONObject start(final String language) throws Exception {
        return onMain(() -> {
            if (!SpeechRecognizer.isRecognitionAvailable(context)) return new JSONObject().put("ok", false).put("error", "SPEECH_RECOGNITION_UNAVAILABLE");
            if (recognizer != null) recognizer.destroy();
            recognizer = SpeechRecognizer.createSpeechRecognizer(context);
            recognizer.setRecognitionListener(new RecognitionListener() {
                public void onResults(Bundle b) { ArrayList<String> r = b.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION); if (r != null && !r.isEmpty()) transcript = r.get(0); }
                public void onError(int e) { } public void onReadyForSpeech(Bundle b) { } public void onBeginningOfSpeech() { }
                public void onRmsChanged(float r) { } public void onBufferReceived(byte[] b) { } public void onEndOfSpeech() { }
                public void onPartialResults(Bundle b) { } public void onEvent(int a, Bundle b) { }
            });
            Intent intent = new Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH);
            intent.putExtra(RecognizerIntent.EXTRA_LANGUAGE, language == null ? "ar-SA" : language);
            intent.putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true);
            recognizer.startListening(intent);
            return new JSONObject().put("ok", true).put("active", true);
        });
    }

    public JSONObject stop() throws Exception {
        return onMain(() -> { if (recognizer != null) recognizer.stopListening(); return new JSONObject().put("ok", true).put("active", false).put("transcript", transcript); });
    }
    public JSONObject status() throws Exception { return new JSONObject().put("ok", true).put("active", recognizer != null).put("transcript", transcript); }
    public JSONObject speak(final String text, final String language) throws Exception {
        return onMain(() -> { if (tts == null) return new JSONObject().put("ok", false).put("error", "TTS_NOT_READY"); tts.setLanguage(Locale.forLanguageTag(language == null ? "ar-SA" : language)); tts.speak(text, TextToSpeech.QUEUE_FLUSH, null, "adam"); return new JSONObject().put("ok", true).put("text", text); });
    }
}
