package eu.faircode.netguard;

/* Community modification, 2026-12-07. GPL v3 or later. */

import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.os.AsyncTask;
import android.os.Bundle;
import android.text.InputType;
import android.view.MenuItem;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.app.NavUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/** Manage local DNS rules, imported files and remote subscriptions. */
public class ActivityDnsFilter extends AppCompatActivity {
    private static final int REQUEST_IMPORT = 1;

    private static final AtomicBoolean updating = new AtomicBoolean(false);
    private boolean running;
    private Button btnUpdate;
    private ListView listView;
    private TextView tvStats;
    private final List<String> urls = new ArrayList<>();
    private ArrayAdapter<String> adapter;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        Util.setTheme(this);
        super.onCreate(savedInstanceState);
        setContentView(R.layout.dnsfilter);
        running = true;

        getSupportActionBar().setTitle(R.string.title_dns_filters);
        getSupportActionBar().setDisplayHomeAsUpEnabled(true);

        btnUpdate = findViewById(R.id.btnUpdateDnsFilters);
        tvStats = findViewById(R.id.tvDnsFilterStats);
        listView = findViewById(R.id.lvDnsFilters);
        adapter = new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, urls);
        listView.setAdapter(adapter);

        findViewById(R.id.btnAddDnsFilter).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                showAddSubscription();
            }
        });
        findViewById(R.id.btnImportDnsFilter).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("*/*");
                startActivityForResult(intent, REQUEST_IMPORT);
            }
        });
        btnUpdate.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                updateSubscriptions();
            }
        });
        findViewById(R.id.btnEditDnsRules).setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                showRuleEditor();
            }
        });
        listView.setOnItemClickListener(new AdapterView.OnItemClickListener() {
            @Override
            public void onItemClick(AdapterView<?> parent, View view, int position, long id) {
                confirmRemove(urls.get(position));
            }
        });

        refresh();
    }

    @Override
    protected void onDestroy() {
        running = false;
        super.onDestroy();
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            NavUtils.navigateUpFromSameTask(this);
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private void showAddSubscription() {
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setHint(R.string.dns_subscription_hint);
        int padding = Util.dips2pixels(20, this);
        input.setPadding(padding, padding / 2, padding, padding / 2);
        new AlertDialog.Builder(this)
                .setTitle(R.string.dns_add_subscription)
                .setView(input)
                .setPositiveButton(android.R.string.ok, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        addSubscription(input.getText().toString());
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void addSubscription(final String url) {
        final Context context = getApplicationContext();
        new AsyncTask<Void, Void, Throwable>() {
            private boolean added;

            @Override
            protected Throwable doInBackground(Void... ignored) {
                try {
                    added = DnsFilterStore.addUrl(context, url);
                    if (added)
                        ServiceSinkhole.reload("DNS subscription added", context, false);
                    return null;
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Throwable error) {
                if (!running)
                    return;
                if (error != null)
                    toast(error.toString());
                else {
                    toast(added ? R.string.dns_subscription_added : R.string.dns_subscription_exists);
                    refresh();
                }
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void confirmRemove(final String url) {
        new AlertDialog.Builder(this)
                .setTitle(R.string.dns_remove_subscription)
                .setMessage(getString(R.string.dns_remove_message, url))
                .setPositiveButton(R.string.menu_clear, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        removeSubscription(url);
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void removeSubscription(final String url) {
        final Context context = getApplicationContext();
        new AsyncTask<Void, Void, Throwable>() {
            @Override
            protected Throwable doInBackground(Void... ignored) {
                try {
                    DnsFilterStore.removeUrl(context, url);
                    ServiceSinkhole.reload("DNS subscription removed", context, false);
                    return null;
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Throwable error) {
                if (!running)
                    return;
                if (error != null)
                    toast(error.toString());
                else
                    refresh();
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void showRuleEditor() {
        new AsyncTask<Void, Void, Object>() {
            @Override
            protected Object doInBackground(Void... ignored) {
                try {
                    return DnsFilterStore.readManualRules(ActivityDnsFilter.this);
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Object result) {
                if (!running)
                    return;
                if (result instanceof Throwable)
                    toast(result.toString());
                else
                    showRuleEditorDialog((String) result);
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void showRuleEditorDialog(String rules) {
        final EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE |
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setMinLines(12);
        input.setGravity(android.view.Gravity.TOP | android.view.Gravity.START);
        input.setHorizontallyScrolling(false);
        input.setHint(R.string.dns_rules_hint);
        input.setText(rules);
        new AlertDialog.Builder(this)
                .setTitle(R.string.dns_edit_rules_title)
                .setView(input)
                .setPositiveButton(R.string.dns_save, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        saveManualRules(input.getText().toString());
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .show();
    }

    private void saveManualRules(final String rules) {
        final Context context = getApplicationContext();
        new AsyncTask<Void, Void, Throwable>() {
            @Override
            protected Throwable doInBackground(Void... ignored) {
                try {
                    DnsFilterStore.saveManualRules(context, rules);
                    ServiceSinkhole.reload("custom DNS rules changed", context, false);
                    return null;
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Throwable error) {
                if (!running)
                    return;
                if (error != null)
                    toast(error.toString());
                else {
                    toast(R.string.msg_completed);
                    refresh();
                }
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_IMPORT && resultCode == RESULT_OK && data != null && data.getData() != null)
            importList(data.getData());
    }

    private void importList(final android.net.Uri uri) {
        final Context context = getApplicationContext();
        new AsyncTask<Void, Void, Throwable>() {
            @Override
            protected Throwable doInBackground(Void... ignored) {
                try {
                    DnsFilterStore.importUri(context, uri);
                    ServiceSinkhole.reload("DNS filter imported", context, false);
                    return null;
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Throwable error) {
                if (!running)
                    return;
                if (error != null)
                    toast(error.toString());
                else {
                    toast(R.string.msg_completed);
                    refresh();
                }
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void updateSubscriptions() {
        if (!updating.compareAndSet(false, true)) {
            toast(R.string.dns_update_running);
            return;
        }
        final Context context = getApplicationContext();
        btnUpdate.setEnabled(false);
        AsyncTask<Void, Void, Object> task = new AsyncTask<Void, Void, Object>() {
            private int succeeded;
            private int failed;
            private final StringBuilder errors = new StringBuilder();

            @Override
            protected Object doInBackground(Void... ignored) {
                try {
                    List<String> subscriptions = DnsFilterStore.getUrls(context);
                    for (String url : subscriptions)
                        try {
                            DnsFilterStore.download(context, url);
                            succeeded++;
                        } catch (Throwable ex) {
                            failed++;
                            if (errors.length() > 0)
                                errors.append("; ");
                            errors.append(url).append(": ").append(ex.getMessage());
                        }
                    ServiceSinkhole.reload("DNS subscriptions updated", context, false);
                    return DnsFilterStore.compile(context);
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Object result) {
                updating.set(false);
                if (!running)
                    return;
                btnUpdate.setEnabled(true);
                if (result instanceof Throwable)
                    toast(result.toString());
                else {
                    showStats((DnsFilterParser.Result) result);
                    if (failed == 0)
                        toast(getString(R.string.dns_update_success, succeeded));
                    else
                        toast(getString(R.string.dns_update_partial, succeeded, failed, errors.toString()));
                    refreshUrls();
                }
            }
        };
        try {
            task.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
        } catch (Throwable ex) {
            updating.set(false);
            btnUpdate.setEnabled(true);
            toast(ex.toString());
        }
    }

    private void refresh() {
        new AsyncTask<Void, Void, Object>() {
            private List<String> loadedUrls = new ArrayList<>();

            @Override
            protected Object doInBackground(Void... ignored) {
                try {
                    loadedUrls = DnsFilterStore.getUrls(ActivityDnsFilter.this);
                    return DnsFilterStore.compile(ActivityDnsFilter.this);
                } catch (Throwable ex) {
                    return ex;
                }
            }

            @Override
            protected void onPostExecute(Object result) {
                if (!running)
                    return;
                if (result instanceof Throwable)
                    tvStats.setText(result.toString());
                else {
                    showStats((DnsFilterParser.Result) result);
                    setUrls(loadedUrls);
                }
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void refreshUrls() {
        new AsyncTask<Void, Void, List<String>>() {
            @Override
            protected List<String> doInBackground(Void... ignored) {
                try {
                    return DnsFilterStore.getUrls(ActivityDnsFilter.this);
                } catch (Throwable ex) {
                    return new ArrayList<>();
                }
            }

            @Override
            protected void onPostExecute(List<String> result) {
                if (running)
                    setUrls(result);
            }
        }.executeOnExecutor(AsyncTask.THREAD_POOL_EXECUTOR);
    }

    private void setUrls(List<String> values) {
        urls.clear();
        urls.addAll(values);
        adapter.notifyDataSetChanged();
        TextView empty = findViewById(R.id.tvDnsSubscriptions);
        empty.setText(values.size() == 0 ? R.string.dns_no_subscriptions : R.string.dns_subscriptions);
    }

    private void showStats(DnsFilterParser.Result result) {
        DnsFilterParser.Stats stats = result.getStats();
        String text = getString(R.string.dns_filter_stats, stats.files, result.getBlocked().size(),
                result.getAllowed().size(), stats.ignoredRules);
        if (stats.truncated)
            text += "\n" + getString(R.string.dns_filter_truncated);
        tvStats.setText(text);
    }

    private void toast(int message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }
}
