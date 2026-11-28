import { DatabaseSync } from 'node:sqlite';
const file=process.argv[2];
if (!file) {
  console.error('Usage: node src/verify-backup.js <sqlite-file>');
  process.exitCode=1;
} else {
  let db;
  try {
    db=new DatabaseSync(file,{readOnly:true});
    const clean=db.prepare('PRAGMA quick_check').all().every(row=>row.quick_check==='ok');
    const mode=db.prepare("SELECT info_value FROM app_identity WHERE info_name='mode'").get()?.info_value;
    if (!clean || !['demo','live'].includes(mode)) throw new Error('Invalid WiFi Sentinel backup');
    console.log(`Verified ${mode} WiFi Sentinel backup`);
  } catch(error) {console.error(error.message);process.exitCode=1;}
  finally {db?.close();}
}
