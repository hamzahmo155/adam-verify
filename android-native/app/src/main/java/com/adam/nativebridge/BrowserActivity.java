package com.adam.nativebridge;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.net.Uri;
import android.webkit.*;
import android.widget.*;
import org.json.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;

public class BrowserActivity extends Activity {
    private WebView web;
    private EditText address;
    private Button summarize;
    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL);
        address=new EditText(this); address.setId(R.id.browser_address); address.setSingleLine(true); address.setHint("ابحث أو اكتب رابط HTTPS"); root.addView(address);
        LinearLayout actions=new LinearLayout(this);
        Button go=new Button(this); go.setText("بحث / فتح"); actions.addView(go);
        Button back=new Button(this); back.setText("رجوع"); actions.addView(back);
        summarize=new Button(this); summarize.setText("تلخيص الصفحة"); actions.addView(summarize); root.addView(actions);
        web=new WebView(this); root.addView(web,new LinearLayout.LayoutParams(-1,0,1)); setContentView(root);
        WebSettings settings=web.getSettings(); settings.setJavaScriptEnabled(true); settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false); settings.setAllowContentAccess(false); settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        android.webkit.CookieManager.getInstance().setAcceptThirdPartyCookies(web,false);
        web.setWebViewClient(new WebViewClient(){
            @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest req){return !"https".equalsIgnoreCase(req.getUrl().getScheme());}
            @Override public void onPageFinished(WebView view,String url){address.setText(url);}
        });
        go.setOnClickListener(v->{String text=address.getText().toString().trim(); if(text.isEmpty())return;
            String url=text.startsWith("https://")?text:"https://www.google.com/search?q="+Uri.encode(text); web.loadUrl(url);});
        back.setOnClickListener(v->{if(web.canGoBack())web.goBack();else finish();});
        summarize.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("تلخيص الصفحة")
            .setMessage("سيُرسل نص الصفحة الظاهر ورابطها إلى مزوّد الذكاء المهيأ لديك لتلخيصه.")
            .setNegativeButton("إلغاء",null).setPositiveButton("تلخيص",(d,w)->capturePage()).show());
    }
    private void capturePage(){
        final String url=web.getUrl(); if(url==null||!url.startsWith("https://"))return;
        summarize.setEnabled(false);
        web.evaluateJavascript("JSON.stringify({url:location.href,text:(document.body?document.body.innerText:'').slice(0,12000)})",raw->{
            try { Object decoded=new JSONTokener(raw).nextValue(); JSONObject page=new JSONObject((String)decoded);
                if(!url.equals(page.optString("url"))||page.optString("text").trim().isEmpty())throw new Exception();
                new Thread(()->sendPage(page)).start();
            }catch(Exception e){summarize.setEnabled(true);Toast.makeText(this,"تعذرت قراءة الصفحة؛ انتظر اكتمال تحميلها.",Toast.LENGTH_LONG).show();}
        });
    }
    private void sendPage(JSONObject page){
        HttpURLConnection connection=null; String answer;
        try {
            connection=(HttpURLConnection)new URL("http://127.0.0.1:3100/page-summary").openConnection();
            connection.setRequestMethod("POST");connection.setDoOutput(true);connection.setConnectTimeout(5000);connection.setReadTimeout(60000);
            connection.setRequestProperty("Content-Type","application/json; charset=utf-8");
            try(OutputStream out=connection.getOutputStream()){out.write(page.toString().getBytes(StandardCharsets.UTF_8));}
            if(connection.getResponseCode()!=200)throw new Exception();
            ByteArrayOutputStream bytes=new ByteArrayOutputStream();try(InputStream in=connection.getInputStream()){byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1)bytes.write(buf,0,n);}
            answer=new JSONObject(bytes.toString("UTF-8")).optString("response","لم يصل ملخص.");
        }catch(Exception e){answer="تعذر التلخيص. تأكد من تشغيل النسخة المحدّثة للمحرك في Termux.";}
        finally{if(connection!=null)connection.disconnect();}
        final String result=answer;runOnUiThread(()->{if(isFinishing())return;summarize.setEnabled(true);new AlertDialog.Builder(this).setTitle("ملخص الصفحة").setMessage(result).setPositiveButton("إغلاق",null).show();});
    }
    @Override protected void onDestroy(){if(web!=null)web.destroy();super.onDestroy();}
}
