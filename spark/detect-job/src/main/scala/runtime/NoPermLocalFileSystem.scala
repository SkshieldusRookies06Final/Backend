package spark.detectmodel.detect.runtime

/**
 * Windows에서만 쓰는 "권한 건드리지 않는" 로컬 파일시스템.
 *
 * Hadoop의 기본 로컬 파일시스템은 파일을 만들거나 지울 때 POSIX 권한(읽기 · 쓰기 · 실행)까지 바꾸려 든다.
 * 그런데 Windows에는 그런 권한 개념이 없어서, Spark가 체크포인트 폴더를 다루다
 * 그래서 "권한은 그냥 넘어가고, 목록 읽기는 순수 자바 파일 API로 하자"는 우회 구현을 하나 둔다.
 * `SparkSessions`가 Windows일 때만 `fs.file.impl`로 끼워 넣는다(리눅스 · 맥에서는 쓰이지 않는다).
 */
private final class NoPermRawLocalFileSystem extends org.apache.hadoop.fs.RawLocalFileSystem {
  override def setPermission(
      p: org.apache.hadoop.fs.Path,
      permission: org.apache.hadoop.fs.permission.FsPermission
  ): Unit = ()

  override def listStatus(f: org.apache.hadoop.fs.Path): Array[org.apache.hadoop.fs.FileStatus] = {
    val localf = pathToFile(f)
    if (!localf.exists()) throw new java.io.FileNotFoundException(s"File $f does not exist")
    if (localf.isFile) return Array(getFileStatus(f))
    val names = Option(localf.list()).getOrElse(Array.empty[String])
    names.map(name => getFileStatus(new org.apache.hadoop.fs.Path(f, name)))
  }
}

final class NoPermLocalFileSystem
    extends org.apache.hadoop.fs.LocalFileSystem(new NoPermRawLocalFileSystem())
