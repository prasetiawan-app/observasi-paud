-- =====================================================================
-- OBSERVASI KECERDASAN MAJEMUK - database untuk Supabase / PostgreSQL
-- Cara pakai: tempel SELURUH isi file ini di Supabase > SQL Editor > Run.
-- Aman dijalankan ulang: data yang sudah ada tidak dihapus.
-- Hasil terakhir menampilkan KODE PEMASANGAN untuk membuat admin pertama.
--
-- Prinsip keamanan: semua tabel ada di skema "app" yang tidak dibuka ke
-- internet. Aplikasi hanya bisa memanggil fungsi api_* di bawah, dan setiap
-- fungsi memeriksa sesi serta peran (admin / guru / ortu) di server.
-- =====================================================================
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists app;
revoke all on schema app from public;

create table if not exists app.admin(
  id bigint generated always as identity primary key,
  nama text not null, pw text not null, dibuat timestamptz not null default now());
create table if not exists app.guru(
  id bigint generated always as identity primary key,
  nama text not null check (length(nama) between 1 and 80),
  pw text, aktif boolean not null default true, dibuat timestamptz not null default now());
create table if not exists app.murid(
  id bigint generated always as identity primary key,
  kode text not null unique, nama text not null check (length(nama) between 1 and 80),
  tgl_lahir date not null, kelompok text not null default '', guru_kelas text not null default '',
  pw text, aktif boolean not null default true, dibuat timestamptz not null default now());
create table if not exists app.observasi(
  id bigint generated always as identity primary key,
  murid_id bigint not null references app.murid(id) on delete cascade,
  guru_id bigint references app.guru(id) on delete set null,
  guru_nama text not null, tanggal date not null, sentra text not null,
  k smallint not null check (k between 0 and 7),
  t smallint not null check (t between 1 and 7),
  a smallint not null check (a between 1 and 20),
  catatan text not null default '' check (length(catatan) <= 1000),
  dibuat timestamptz not null default now());
create table if not exists app.sesi(
  token_hash bytea primary key, peran text not null check (peran in ('admin','guru','ortu')),
  ref_id bigint not null, habis timestamptz not null);
create table if not exists app.gagal(
  id bigint generated always as identity primary key,
  kunci text not null, ip text not null default '', waktu timestamptz not null default now());
create table if not exists app.pengaturan(kunci text primary key, nilai jsonb not null);

create unique index if not exists guru_nama_u on app.guru (lower(nama));
create unique index if not exists admin_nama_u on app.admin (lower(nama));
create unique index if not exists murid_nama_u on app.murid (lower(nama), tgl_lahir);
create unique index if not exists obs_u on app.observasi (murid_id, tanggal, k, t, a, guru_nama, sentra);
create index if not exists obs_tgl on app.observasi (tanggal desc, id desc);
create index if not exists obs_guru on app.observasi (guru_id);
create index if not exists gagal_i on app.gagal (kunci, waktu);
create index if not exists gagal_ip on app.gagal (ip, waktu);

alter table app.admin enable row level security;
alter table app.guru enable row level security;
alter table app.murid enable row level security;
alter table app.observasi enable row level security;
alter table app.sesi enable row level security;
alter table app.gagal enable row level security;
alter table app.pengaturan enable row level security;
revoke all on all tables in schema app from public;

insert into app.pengaturan values ('sekolah', jsonb_build_object(
  'nama','TK Batutis Al-Ilmi','yayasan','Yayasan Batutis Al-Ilmi','npsn','69996123',
  'alamat','Jl. Kampung Pekayon RT.10/RW.04, Pekayon Jaya, Bekasi Selatan, Kota Bekasi 17148',
  'telp','0813 8842 0811','kota','Bekasi','kepsek','','logo','')) on conflict do nothing;
insert into app.pengaturan values ('kode_pasang',
  to_jsonb(upper(encode(extensions.gen_random_bytes(6),'hex')))) on conflict do nothing;

-- ---------- fungsi dalam (tidak bisa dipanggil dari internet) ----------
create or replace function app.rapi(s text) returns text language sql immutable
  set search_path = '' as $$ select trim(regexp_replace(coalesce(s,''),'\s+',' ','g')) $$;

create or replace function app.hari_ini() returns date language sql stable
  set search_path = '' as $$ select (now() at time zone 'Asia/Jakarta')::date $$;

create or replace function app.ip() returns text language plpgsql stable set search_path = '' as $$
declare h json;
begin
  h := nullif(current_setting('request.headers', true),'')::json;
  return coalesce(h->>'cf-connecting-ip', trim(split_part(h->>'x-forwarded-for',',',1)), '');
exception when others then return ''; end $$;

create or replace function app.hash_pw(p text) returns text language sql volatile
  set search_path = '' as $$ select extensions.crypt(p, extensions.gen_salt('bf',9)) $$;

create or replace function app.cek(p_token text, p_peran text[]) returns app.sesi
language plpgsql stable set search_path = '' as $$
declare s app.sesi; ok boolean;
begin
  select * into s from app.sesi where token_hash = extensions.digest(coalesce(p_token,''),'sha256') and habis > now();
  if not found then raise exception 'SESI_HABIS' using errcode='28000'; end if;
  ok := case s.peran when 'admin' then exists(select 1 from app.admin where id=s.ref_id)
    when 'guru' then exists(select 1 from app.guru where id=s.ref_id and aktif)
    else exists(select 1 from app.murid where id=s.ref_id and aktif) end;
  if not ok then raise exception 'SESI_HABIS' using errcode='28000'; end if;
  if not s.peran = any(p_peran) then raise exception 'Peran ini tidak boleh melakukan tindakan tersebut.' using errcode='42501'; end if;
  return s;
end $$;

create or replace function app.buat_sesi(p_peran text, p_ref bigint) returns text
language plpgsql set search_path = '' as $$
declare t text := encode(extensions.gen_random_bytes(32),'hex');
begin
  delete from app.sesi where habis < now();
  insert into app.sesi values (extensions.digest(t,'sha256'), p_peran, p_ref,
    now() + case p_peran when 'admin' then interval '12 hours' when 'guru' then interval '14 days' else interval '30 days' end);
  return t;
end $$;

-- ---------- fungsi yang dipanggil aplikasi ----------
create or replace function public.api_status() returns jsonb language sql stable security definer
  set search_path = '' as $$
  select jsonb_build_object('ada_admin', exists(select 1 from app.admin),
    'sekolah', (select jsonb_build_object('nama',nilai->'nama','logo',nilai->'logo') from app.pengaturan where kunci='sekolah')) $$;

create or replace function public.api_pasang(kode text, nama text, password text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare v_id bigint;
begin
  perform pg_advisory_xact_lock(771);
  if exists(select 1 from app.admin) then return jsonb_build_object('error','Admin sudah ada. Silakan masuk.'); end if;
  if (select count(*) from app.gagal where kunci='pasang' and waktu > now()-interval '1 hour') >= 10 then
    return jsonb_build_object('error','Terlalu banyak percobaan. Coba lagi satu jam lagi.'); end if;
  if upper(app.rapi(kode)) is distinct from (select nilai#>>'{}' from app.pengaturan where kunci='kode_pasang') then
    insert into app.gagal(kunci,ip) values ('pasang',app.ip());
    return jsonb_build_object('error','Kode pemasangan salah.'); end if;
  if app.rapi(nama)='' then return jsonb_build_object('error','Isi nama admin.'); end if;
  if length(coalesce(password,'')) not between 8 and 72 then return jsonb_build_object('error','Password admin 8 sampai 72 karakter.'); end if;
  insert into app.admin(nama,pw) values (app.rapi(nama), app.hash_pw(password)) returning id into v_id;
  delete from app.pengaturan where kunci='kode_pasang';
  return jsonb_build_object('token', app.buat_sesi('admin',v_id), 'peran','admin','nama',app.rapi(nama));
end $$;

create or replace function public.api_masuk(peran text, nama text, password text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare n text := lower(app.rapi(nama)); kunci_ text; v_ip text := app.ip(); r record; pw_ text := left(coalesce(password,''),72);
  v_id bigint; v_nama text;
begin
  if peran not in ('admin','guru','ortu') or n = '' then return jsonb_build_object('error','Isi nama dan password.'); end if;
  kunci_ := peran||'|'||left(n,80);
  perform pg_advisory_xact_lock(hashtext(kunci_));   -- percobaan serentak tetap dihitung satu per satu
  delete from app.gagal where waktu < now() - interval '2 days';
  if (select count(*) from app.gagal g where g.kunci=kunci_ and g.waktu > now()-interval '15 minutes') >= 5
     or (select count(*) from app.gagal g where g.kunci=kunci_ and g.waktu > now()-interval '1 day') >= 25
     or (v_ip <> '' and (select count(*) from app.gagal g where g.ip=v_ip and g.waktu > now()-interval '1 hour') >= 60) then
    return jsonb_build_object('error','Terlalu banyak percobaan salah. Tunggu 15 menit lalu coba lagi, atau hubungi admin sekolah.');
  end if;
  if peran='admin' then
    select x.id,x.nama into v_id,v_nama from app.admin x where lower(x.nama)=n and x.pw = extensions.crypt(pw_, x.pw);
  elsif peran='guru' then
    select x.id,x.nama into v_id,v_nama from app.guru x where lower(x.nama)=n and x.aktif and x.pw is not null and x.pw = extensions.crypt(pw_, x.pw);
  else
    for r in select * from app.murid x where lower(x.nama)=n and x.aktif loop
      if (r.pw is null and to_char(r.tgl_lahir,'DDMMYYYY') = regexp_replace(pw_,'[^0-9]','','g'))
         or (r.pw is not null and r.pw = extensions.crypt(pw_, r.pw)) then v_id := r.id; v_nama := r.nama; end if;
    end loop;
  end if;
  if v_id is null then
    insert into app.gagal(kunci,ip) values (kunci_,v_ip);
    return jsonb_build_object('error','Nama atau password tidak cocok.');
  end if;
  delete from app.gagal g where g.kunci=kunci_;
  return jsonb_build_object('token',app.buat_sesi(peran,v_id),'peran',peran,'nama',v_nama);
end $$;

create or replace function public.api_keluar(token text) returns jsonb language plpgsql security definer set search_path = '' as $$
begin delete from app.sesi where token_hash = extensions.digest(coalesce(token,''),'sha256'); return '{"ok":true}'; end $$;

create or replace function public.api_awal(token text) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin','guru','ortu']);
begin
  return jsonb_build_object('peran',s.peran,'hari_ini',app.hari_ini(),
    'nama', case s.peran when 'admin' then (select a.nama from app.admin a where a.id=s.ref_id)
      when 'guru' then (select g.nama from app.guru g where g.id=s.ref_id) else (select m.nama from app.murid m where m.id=s.ref_id) end,
    'sekolah',(select nilai from app.pengaturan where kunci='sekolah'),
    'murid', coalesce((select jsonb_agg(jsonb_build_object('id',m.id,'c',m.kode,'n',m.nama,'b',m.tgl_lahir,'kl',m.kelompok,'gk',m.guru_kelas,
        'aktif',m.aktif,'pwsendiri',m.pw is not null) || jsonb_build_object('jml',coalesce(o.j,0),'akhir',o.x) order by m.nama, m.id)
      from app.murid m left join (select murid_id, count(*) j, max(tanggal) x from app.observasi where s.peran<>'ortu' or murid_id=s.ref_id group by 1) o on o.murid_id=m.id
      where s.peran='admin' or (s.peran='guru' and m.aktif) or (s.peran='ortu' and m.id=s.ref_id)),'[]'::jsonb),
    'guru', case when s.peran='admin' then coalesce((select jsonb_agg(jsonb_build_object('id',g.id,'nama',g.nama,'aktif',g.aktif,'adapw',g.pw is not null,
        'jml',(select count(*) from app.observasi o where o.guru_id=g.id)) order by g.nama) from app.guru g),'[]'::jsonb) else '[]'::jsonb end);
end $$;

create or replace function public.api_ganti_password(token text, lama text, baru text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin','guru','ortu']); ok boolean; mn int; kunci_ text;
begin
  kunci_ := 'ganti|'||s.peran||s.ref_id;
  perform pg_advisory_xact_lock(hashtext(kunci_));
  if (select count(*) from app.gagal g where g.kunci=kunci_ and g.waktu > now()-interval '15 minutes') >= 5 then
    return jsonb_build_object('error','Terlalu banyak percobaan salah. Tunggu 15 menit.'); end if;
  mn := case s.peran when 'admin' then 8 else 6 end;
  if length(coalesce(baru,'')) not between mn and 72 then return jsonb_build_object('error','Password baru minimal '||mn||' karakter.'); end if;
  ok := case s.peran
    when 'admin' then exists(select 1 from app.admin where id=s.ref_id and pw=extensions.crypt(lama,pw))
    when 'guru' then exists(select 1 from app.guru where id=s.ref_id and pw=extensions.crypt(lama,pw))
    else exists(select 1 from app.murid where id=s.ref_id and ((pw is null and to_char(tgl_lahir,'DDMMYYYY')=regexp_replace(lama,'[^0-9]','','g')) or pw=extensions.crypt(lama,pw))) end;
  if not ok then insert into app.gagal(kunci,ip) values (kunci_,app.ip()); return jsonb_build_object('error','Password lama salah.'); end if;
  if s.peran='admin' then update app.admin set pw=app.hash_pw(baru) where id=s.ref_id;
  elsif s.peran='guru' then update app.guru set pw=app.hash_pw(baru) where id=s.ref_id;
  else update app.murid set pw=app.hash_pw(baru) where id=s.ref_id; end if;
  delete from app.sesi x where x.peran=s.peran and x.ref_id=s.ref_id and x.token_hash<>s.token_hash;
  return '{"ok":true}';
end $$;

-- murid: data = [{id?, nama, tgl_lahir, kelompok, guru_kelas}]; satu baris dari formulir atau banyak baris dari tempelan Excel
create or replace function public.api_murid_simpan(token text, data jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); d jsonb; v_id bigint; v_nama text; v_tgl date; baru int := 0; ubah int := 0; lewat int := 0; no int;
begin
  if jsonb_typeof(data) <> 'array' or jsonb_array_length(data) > 1000 then raise exception 'Data tidak valid (maksimal 1000 baris).'; end if;
  perform pg_advisory_xact_lock(772);
  select coalesce(max(nullif(regexp_replace(kode,'\D','','g'),'')::int),0) into no from app.murid;
  for d in select * from jsonb_array_elements(data) loop
    v_nama := app.rapi(d->>'nama'); v_tgl := (d->>'tgl_lahir')::date; v_id := (d->>'id')::bigint;
    if v_nama = '' then raise exception 'Nama murid kosong.'; end if;
    if v_tgl is null or v_tgl > app.hari_ini() or v_tgl < app.hari_ini() - interval '12 years' then raise exception 'Tanggal lahir % tidak masuk akal.', v_nama; end if;
    if exists(select 1 from app.murid m where lower(m.nama)=lower(v_nama) and m.tgl_lahir=v_tgl and m.id is distinct from v_id) then
      if v_id is null and jsonb_array_length(data) > 1 then lewat := lewat+1; continue; end if;
      raise exception 'Murid dengan nama dan tanggal lahir yang sama sudah ada.'; end if;
    if v_id is null then
      no := no+1; baru := baru+1;
      insert into app.murid(kode,nama,tgl_lahir,kelompok,guru_kelas) values ('A'||lpad(no::text,greatest(3,length(no::text)),'0'),v_nama,v_tgl,left(app.rapi(d->>'kelompok'),40),left(app.rapi(d->>'guru_kelas'),80));
    else
      update app.murid set nama=v_nama,tgl_lahir=v_tgl,kelompok=left(app.rapi(d->>'kelompok'),40),guru_kelas=left(app.rapi(d->>'guru_kelas'),80) where id=v_id;
      if not found then raise exception 'Murid tidak ditemukan.'; end if; ubah := ubah+1;
    end if;
  end loop;
  return jsonb_build_object('baru',baru,'ubah',ubah,'lewat',lewat);
end $$;

create or replace function public.api_murid_aksi(token text, id bigint, aksi text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); v_id bigint := id;
begin
  if aksi='hapus' then delete from app.murid m where m.id=v_id;
  elsif aksi='aktif' then update app.murid m set aktif=true where m.id=v_id;
  elsif aksi='nonaktif' then update app.murid m set aktif=false where m.id=v_id;
  elsif aksi='reset' then update app.murid m set pw=null where m.id=v_id;
    delete from app.gagal g where g.kunci=(select 'ortu|'||lower(m.nama) from app.murid m where m.id=v_id);
  else raise exception 'Aksi tidak dikenal.'; end if;
  if aksi<>'aktif' then delete from app.sesi x where x.peran='ortu' and x.ref_id=v_id; end if;
  return '{"ok":true}';
end $$;

create or replace function public.api_guru_simpan(token text, id bigint, nama text, password text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); v_id bigint := id; n text := app.rapi(nama); p text := nullif(password,'');
begin
  if n='' then raise exception 'Isi nama guru.'; end if;
  if (v_id is null or p is not null) and length(coalesce(p,'')) not between 6 and 72 then raise exception 'Password guru minimal 6 karakter.'; end if;
  if exists(select 1 from app.guru g where lower(g.nama)=lower(n) and g.id is distinct from v_id) then raise exception 'Nama guru sudah ada.'; end if;
  if v_id is null then insert into app.guru(nama,pw) values (n,app.hash_pw(p));
  else
    update app.guru g set nama=n, pw=case when p is null then g.pw else app.hash_pw(p) end where g.id=v_id;
    if p is not null then delete from app.sesi x where x.peran='guru' and x.ref_id=v_id; delete from app.gagal g where g.kunci='guru|'||lower(n); end if;
  end if;
  return '{"ok":true}';
end $$;

create or replace function public.api_guru_aksi(token text, id bigint, aksi text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); v_id bigint := id;
begin
  if aksi='hapus' then delete from app.guru g where g.id=v_id;            -- catatan lamanya tetap ada
  elsif aksi in ('aktif','nonaktif') then update app.guru g set aktif=(aksi='aktif') where g.id=v_id;
  else raise exception 'Aksi tidak dikenal.'; end if;
  if aksi<>'aktif' then delete from app.sesi x where x.peran='guru' and x.ref_id=v_id; end if;
  return '{"ok":true}';
end $$;

create or replace function public.api_catat(token text, murid_id bigint, tanggal date, sentra text, k int, t int, kegiatan int[], catatan text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['guru']); v_m bigint := murid_id; g text; n int;
begin
  select x.nama into g from app.guru x where x.id=s.ref_id;
  if not exists(select 1 from app.murid m where m.id=v_m and m.aktif) then raise exception 'Murid tidak ditemukan.'; end if;
  if tanggal is null or tanggal > app.hari_ini() or tanggal < (select m.tgl_lahir from app.murid m where m.id=v_m) then raise exception 'Tanggal observasi tidak valid.'; end if;
  if app.rapi(sentra)='' or coalesce(cardinality(kegiatan),0) not between 1 and 20 then raise exception 'Pilih sentra dan minimal satu kegiatan.'; end if;
  insert into app.observasi(murid_id,guru_id,guru_nama,tanggal,sentra,k,t,a,catatan)
    select v_m,s.ref_id,g,api_catat.tanggal,left(app.rapi(api_catat.sentra),60),api_catat.k,api_catat.t,x,left(trim(coalesce(api_catat.catatan,'')),1000)
    from (select distinct unnest(kegiatan) x) q on conflict do nothing;
  get diagnostics n = row_count;
  return jsonb_build_object('tersimpan',n,'sudah_ada',(select count(distinct x) from unnest(kegiatan) x)-n);
end $$;

create or replace function public.api_catatan_hapus(token text, id bigint) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin','guru']); v_id bigint := id;
begin
  delete from app.observasi o where o.id=v_id and (s.peran='admin' or o.guru_id=s.ref_id);
  if not found then raise exception 'Catatan tidak ditemukan, atau bukan catatanmu.'; end if;
  return '{"ok":true}';
end $$;

create or replace function public.api_laporan(token text, murid_id bigint, dari date, sampai date) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin','guru','ortu']); v_m bigint := murid_id;
begin
  if s.peran='ortu' then v_m := s.ref_id; end if;       -- orang tua selalu hanya anaknya sendiri
  return coalesce((select jsonb_agg(jsonb_build_object('d',o.tanggal,'g',o.guru_nama,'s',o.sentra,'k',o.k,'t',o.t,'a',o.a) order by o.tanggal,o.id)
    from app.observasi o where o.murid_id=v_m and o.tanggal between dari and sampai),'[]'::jsonb);
end $$;

-- kode = k*1000 + t*100 + a (dikirim aplikasi untuk pencarian teks kegiatan)
create or replace function public.api_database(token text, murid_id bigint, cari text, kode int[], mulai int, banyak int) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin','guru']); v_m bigint := murid_id; c text := lower(app.rapi(cari));
begin
  return (with f as (select o.*, m.kode kd, m.nama mn, m.tgl_lahir tl from app.observasi o join app.murid m on m.id=o.murid_id
      where (v_m is null or o.murid_id=v_m) and (s.peran='admin' or o.guru_id=s.ref_id)
        and (c='' or strpos(lower(o.guru_nama),c)>0 or strpos(lower(o.sentra),c)>0 or strpos(lower(m.nama),c)>0 or (o.k*1000+o.t*100+o.a) = any(coalesce(api_database.kode,'{}')))),
    p as (select * from f order by tanggal desc, id desc offset greatest(coalesce(mulai,0),0) limit least(greatest(coalesce(banyak,50),1),2000))
    select jsonb_build_object('total',(select count(*) from f),'baris',coalesce((select jsonb_agg(jsonb_build_object(
      'id',p.id,'d',p.tanggal,'c',p.kd,'mn',p.mn,'b',p.tl,'g',p.guru_nama,'s',p.sentra,'k',p.k,'t',p.t,'a',p.a,'n',p.catatan) order by p.tanggal desc,p.id desc) from p),'[]'::jsonb)));
end $$;

create or replace function public.api_sekolah_simpan(token text, data jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); d jsonb;
begin
  select jsonb_object_agg(key, case when key='logo' then value else left(app.rapi(value),200) end) into d
    from jsonb_each_text(data) where key in ('nama','yayasan','npsn','alamat','telp','kota','kepsek','logo');
  if coalesce(d->>'nama','')='' then raise exception 'Isi nama sekolah.'; end if;
  if coalesce(d->>'logo','')<>'' and (length(d->>'logo')>400000 or d->>'logo' !~ '^data:image/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$') then raise exception 'File logo tidak valid.'; end if;
  update app.pengaturan set nilai = nilai || d where kunci='sekolah';
  return '{"ok":true}';
end $$;

-- cadangan: observasi diambil bertahap supaya tetap ringan pada ratusan ribu baris
create or replace function public.api_cadangan(token text, setelah bigint) returns jsonb
language plpgsql stable security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); 
begin
  return coalesce((select jsonb_agg(jsonb_build_array(q.id,q.kd,q.guru_nama,q.tanggal,q.sentra,q.k,q.t,q.a,q.catatan) order by q.id) from
    (select o.*, m.kode kd from app.observasi o join app.murid m on m.id=o.murid_id where o.id>coalesce(setelah,0) order by o.id limit 4000) q),'[]'::jsonb);
end $$;

-- pulihkan: murid dicocokkan lewat kode, data yang sudah ada dilewati
create or replace function public.api_pulihkan(token text, murid jsonb, guru jsonb, observasi jsonb) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare s app.sesi := app.cek(token, array['admin']); a int; b int; c int;
begin
  if exists(select 1 from jsonb_array_elements(coalesce(murid,'[]')) x join app.murid m on m.kode=x->>'c'
            where lower(m.nama)<>lower(app.rapi(x->>'n')) or m.tgl_lahir<>(x->>'b')::date) then
    raise exception 'Kode murid di file cadangan bentrok dengan murid lain di database ini. Pulihkan ke database kosong.'; end if;
  insert into app.murid(kode,nama,tgl_lahir,kelompok,guru_kelas,aktif) select x->>'c',app.rapi(x->>'n'),(x->>'b')::date,coalesce(x->>'kl',''),coalesce(x->>'gk',''),coalesce((x->>'aktif')::boolean,true)
    from jsonb_array_elements(coalesce(murid,'[]')) x on conflict do nothing; get diagnostics a = row_count;
  insert into app.guru(nama,aktif) select app.rapi(x->>'nama'),coalesce((x->>'aktif')::boolean,true) from jsonb_array_elements(coalesce(guru,'[]')) x on conflict do nothing; get diagnostics b = row_count;
  insert into app.observasi(murid_id,guru_id,guru_nama,tanggal,sentra,k,t,a,catatan)
    select m.id,(select g.id from app.guru g where lower(g.nama)=lower(x->>2)),x->>2,(x->>3)::date,x->>4,(x->>5)::int,(x->>6)::int,(x->>7)::int,coalesce(x->>8,'')
    from jsonb_array_elements(coalesce(observasi,'[]')) x join app.murid m on m.kode=x->>1 on conflict do nothing; get diagnostics c = row_count;
  return jsonb_build_object('murid',a,'guru',b,'observasi',c);
end $$;

-- ---------- izin: hanya fungsi api_* yang terbuka ----------
do $$ declare f record; begin
  for f in select p.oid::regprocedure sig, n.nspname from pg_proc p join pg_namespace n on n.oid=p.pronamespace
           where n.nspname='app' or (n.nspname='public' and p.proname like 'api\_%') loop
    execute format('revoke all on function %s from public', f.sig);
    execute format('revoke all on function %s from authenticated', f.sig);  -- aplikasi tidak memakai akun Supabase Auth
    if f.nspname='public' then execute format('grant execute on function %s to anon', f.sig); end if;
  end loop; end $$;
notify pgrst, 'reload schema';

select coalesce((select nilai#>>'{}' from app.pengaturan where kunci='kode_pasang'),'(admin sudah dibuat)') as kode_pemasangan;
